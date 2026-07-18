---
author: architect
responsible: architect
phase: 39
milestone: v6.0
status: complete
parent_artifacts:
  - .planning/phases/39/PLAN.md
  - .planning/phases/39/CONTEXT.md
---

# Phase 39 — SUMMARY (determinism, release & close)

The v6.0 milestone-close phase: determinism pinned, byte-unchanged-default + clean-graph gates
re-verified, docs refreshed, an independent security review passed (no High/Critical), and the
MILESTONE-AUDIT confirms the built system refines the v6 intent. All 5 SCs met.

## Delivered

- **BUILD-11 gates (SC2/SC3):** default `cargo tree -e no-dev` sha256 == `a7753795…` (v5 baseline,
  byte-unchanged); default `cargo test` == 342/0. `scripts/banned-dep-gate.sh` PASS across default +
  all three `proto-*` graphs; `--negative-control` fires (redb/aws-lc-sys/`*-sys`). `isolation-gate.sh`
  PASS. Each adapter feature builds alone (`proto-graphql`/`proto-openapi`/`proto-ws`), combined, and
  `proto-ws,jstier4_qjs`. (musl static-link/ldd/reproducible byte-hash remain CI-only — toolchain
  absent locally; honestly marked, not faked.)
- **BUILD-12 determinism (SC1):** `tests/protocol_output.rs::recovery_and_capability_table_are_
  deterministic` — the capability table, WS discovery, GraphQL introspection import, and OpenAPI
  spec import are byte-identical across repeated runs, with deterministic (sorted) output order. The
  bounded stochastic paths (GraphQL fallback probing, WS read window) are exercised deterministically
  by `graphql_integration` / `ws_integration` against fixed in-process fixtures (net-free).
- **Docs (SC4):** `docs/ARCHITECTURE.md` gains a "v6.0 — Protocol reconstruction" section (the
  `ProtocolAdapter` seam, the three adapters, the WS discovery pipeline, the gated harness doors, the
  §9.3 honest capability registry + output rendering, the extended send-monopoly). `docs/BUILD.md`
  gains a "v6 surface" section (feature matrix, deps, dev-dep, the v6 test files, the byte-unchanged
  invariant).
- **Security review (SC5) — PASS, no High/Critical.** An independent read-only audit CONFIRMED all
  five security claims against the code with line-level evidence:
  1. `inject_json_read*` exempt ONLY the destructive-method gate; scope/destructive-URL/budget/rate +
     the sole send always run. The only callers are graphql's `introspect`/`probe_fallback`/`exercise`;
     `exercise` returns `None` before sending for any non-query, so no mutation path reaches the door
     (the mutating `inject_json` door has no caller).
  2. `ws_send` denies neutrally without `allow_destructive` (full gate chain before any connect;
     scheme-mapped scope check fails CLOSED on any non-ws(s) scheme — no bypass).
  3. WS credentials origin-scoped for both `ws://` and `wss://` (authority match via url-crate default
     ports 80/443); cross-origin (incl. different port) carries no header + no cookies.
  4. No `src/protocol/**` file reaches a client outside its `test-bypass` control; the source-scan
     covers all five files + the WS-client tokens and is fireable (I also verified EMPIRICALLY: the
     scan FAILS under `--features proto-ws,test-bypass` on ws.rs `.upgrade(`/`into_websocket`).
  5. No `NotPresent` variant; `adapter_capability_table` always lists every adapter (disabled ⇒
     `Unavailable`).
  Additional clean scans: parse-DoS (10 MiB body cap + serde recursion limit), WS amplification
  (bounded 8×500ms read + binary summarized), no SSRF via a poisoned schema (egress endpoints are
  always the caller-supplied in-scope target, re-checked in the harness). No findings to track.
- **MILESTONE-AUDIT (SC5):** `.planning/MILESTONE-AUDIT.md` rewritten for v6 (system re-read from HEAD,
  refinement check PASS); `MILESTONES.md` gains the v6 shipped entry.

## Files touched

`docs/ARCHITECTURE.md`, `docs/BUILD.md`, `tests/protocol_output.rs` (determinism test),
`.planning/{MILESTONE-AUDIT.md, MILESTONES.md, STATE.md}`.
