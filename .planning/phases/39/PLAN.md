---
author: architect
responsible: architect
phase: 39
milestone: v6.0
status: active
parent_artifacts:
  - .planning/phases/39/CONTEXT.md
---

# Phase 39 — PLAN (determinism, release & close)

## Steps

1. **BUILD-11 gates (verify + record):** default `cargo tree -e no-dev` == `a7753795…`; default
   `cargo test` == 342/0; `banned-dep-gate.sh` + `--negative-control` PASS across default + all
   `proto-*` graphs. Confirm EACH adapter feature builds alone (`proto-graphql`, `proto-openapi`,
   `proto-ws`) + combined + `proto-ws,jstier4_qjs`. (musl static-link/ldd/byte-hash = CI-only.)
2. **BUILD-12 determinism (SC1):** a net-free determinism test asserting byte-identical decision
   output across two fixed-seed runs over the new protocol paths (GraphQL bounded-probe order, WS
   read window). Reuse in-process fixtures. Add only if a genuine gap exists over the existing
   `graphql_integration` / `ws_integration` deterministic coverage.
3. **Security review (SC5, independent):** audit the v6 protocol attack surface — the harness doors
   (`inject_json_read` method-gate exemption: confirm no mutation reaches it; `ws_send` destructive
   gate: no frame egresses without `allow_destructive`; `wss://` origin-scoping), send-monopoly
   (source-scan + SMTC), honesty (no NOT_PRESENT). Findings by severity; no High/Critical to ship.
4. **Docs refresh (SC4):** `docs/ARCHITECTURE.md` + `docs/BUILD.md` gain the v6 protocol layer
   (`ProtocolAdapter` seam, the three adapters, WS discovery pipeline, the §9.3 capability table +
   its output rendering, the feature matrix).
5. **MILESTONE-AUDIT (SC5):** re-read the built v6 system against the milestone intent (protocol-aware
   reach; every send behind the one chokepoint; byte-unchanged default; honest capability registry);
   write `.planning/MILESTONE-AUDIT.md` v6 section + update `MILESTONES.md`.
6. Close: update STATE (milestone shipped).

## Verification (5 SCs)

SC1 determinism; SC2 BUILD-11 graph+gates; SC3 all adapter builds + reproducible (CI byte-hash);
SC4 docs; SC5 security review (no High/Critical) + MILESTONE-AUDIT (refinement check).
