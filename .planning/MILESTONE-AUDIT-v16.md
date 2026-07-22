---
author: architect
responsible: architect
phase: v16.0-close
status: complete
parent_artifacts: [.planning/ROADMAP.md, .planning/REQUIREMENTS.md, .planning/SECURITY-REVIEW-v16.md]
grounding: HIGH (cargo-authoritative; independently re-verified at HEAD 85c40aa)
---

# Milestone Audit — v16.0 Honest HTTP/2 transport + safe h2 detection

**Verdict: PASS (HIGH grounding).** The built system refines the v16.0 intent. Every one of the 11
requirements is implemented at its research-locked ceiling; the milestone's central honesty thesis — the
named malformed-frame h2-desync smuggling suite is architecturally unreachable through the one gated
well-behaved reqwest→hyper→h2 client — is faithfully implemented as source-cited `Unavailable`, not faked
`Supported`. Default binary byte-unchanged. Independent security review PASSED (0 Critical/High/Medium/Low).

## Method

Refinement check (does the concrete system satisfy the abstract milestone intent?), driver-run, grounded in
the DISK REALITY at HEAD `85c40aa`, not the phase SUMMARYs. The architect independently re-verified the
load-bearing gates; the independent security review re-verified the SEC-18 invariants against code.

## Requirement-by-requirement (11/11)

| REQ | Phase | Built reality (verified) | Status |
|---|---|---|---|
| H2-01 | 91 | `h2probe = ["inject","reqwest/http2"]` OFF by default; `#[cfg]`-gated ALPN in shared `rustls_config()`; net-free h2c codec test + dev-dep rustls+ring TLS-ALPN fixture (FORK-2 confirmed, no CI caveat) | ✅ |
| H2-02 | 91 | Version-pinned client PAIR (h1-pinned + h2) on same config through `inject_as_gated`; `#[cfg]`-gated owned-String `HarnessResult.version` from `response.version()` | ✅ |
| H2-03 | 92 | Hidden-h2 prior-knowledge GET through the one gated door, read-classified → `DiscoveryOnly`; h1-only firing negative control | ✅ |
| H2DESYNC-01 | 92 | h2-vs-h1 downgrade fingerprint via the version-pinned PAIR (not per-request `.version()`), benign-normalization baselining → `DiscoveryOnly`/`Degraded`; non-downgrading negative control | ✅ |
| H2DESYNC-02 | 91→93 | P91 feasibility spike recorded `gate_result: infeasible`; P93 Branch B renders tunnelling `Unavailable`, cites the verdict + wall proof; `tests/h2desync_no_smuggle.rs` proves no smuggling-prefix code in `detect::` | ✅ |
| H2DESYNC-03 | 94 | `rapid_reset.rs`+`knobs.rs`+`budget.rs`+`contract.rs`: bounded future-drop-RST burst (k≤10, single conn) via in-harness `rapid_reset_burst`, reserved `EnumBudget` (non-starvation), keys on error-rate/latency (NOT GOAWAY) → `Degraded`, `PolicyBlocked` w/o `--allow-destructive` | ✅ |
| H2DESYNC-04 | 94 | 7 reserved families (h2.CL/h2.TE/CRLF/pseudo/CONTINUATION-flood/rapid-reset-vuln-confirm/tunnelling) render `Unavailable` with source-cited notes; empirical wall proof fires; passive DoS fingerprint `NotObserved` (no active flood); CWE-444/400 never 840 | ✅ |
| OUT-19 | 95 | `tests/h2desync_serialize.rs` round-trips the 4 h2 findings + the full coverage table across JSON/NDJSON/SARIF 2.1.0; run-level results kept separate from the static build-capability table; `Unavailable` when h2probe off; default output byte-identical | ✅ |
| SEC-18 | 92–95 | Recursive send-monopoly scan covers `h2desync/**`; `_h2_bypass_direct_send`/`_h2desync_bypass_direct_send` controls FIRE under `h2probe,test-bypass`; no-new-egress; destructive gating; PII hygiene; per-request gate denial — all re-verified by the independent security review | ✅ |
| BUILD-31 | 91,95 | `cargo tree -e no-dev` sha `== a7753795b130…` (independently confirmed); h2probe graph adds EXACTLY {fnv,h2,tokio-util}; banned-dep gate + inverse firing control PASS; nm cfg-coverage 2/2; clippy 0 new | ✅ |
| BUILD-32 | 94,95 | Net-free deterministic suite green; aggregate firing controls; musl `--release` static-PIE default + `--features h2probe` (local build verified; reproducible-hash leg CI-only); README + `docs/ARCHITECTURE.md` refreshed | ✅ |

## Independently re-verified gates (driver, not trusting SUMMARYs)

- **Byte-unchanged default:** `cargo tree -e no-dev | sha256sum` = `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34` — matches the keystone. **Held across all 5 phases.**
- **Banned-dep gate:** `scripts/banned-dep-gate.sh` PASS — h2probe graph permits `h2`, carries no aws-lc/`*-sys`/native-tls/gRPC; both synthetic firing controls fire (race detector fires on h2/tonic/prost; h2probe detector fires on aws-lc-sys). `openssl-probe` is a pre-existing pure-Rust cert-locator in the default graph, NOT banned OpenSSL FFI.
- **Test suite:** `cargo test --features h2probe` — every suite 0-failed, exit 0 (lib 236/0 + all h2 integration suites). Security review reproduced default 382/0, h2probe 516/0.
- **Honesty rendering (`src/detect/h2desync/reserved.rs`):** tunnelling `Unavailable` cites the P91 infeasible verdict + `tests/h2probe_feasibility.rs`; malformed suite `Unavailable` cites the raw-frame-control wall; hidden-h2/downgrade real oracles (`DiscoveryOnly`); rapid-reset real `Degraded` oracle. No family overclaims `Supported`.
- **Independent security review:** `.planning/SECURITY-REVIEW-v16.md` — PASS, 0 Critical/High/Medium/Low, 3 Info accepted (bounded rapid-reset RoE residue; hygiene-by-construction; carried grep+CI-only musl note).

## Refinement judgment

The milestone was reshaped at intake by source-verified 4-dim research [FORK 0, co-driver-locked]: the named
malformed smuggling suite is infeasible/unsafe through the single-chokepoint well-behaved client. Rather than
fake capability, v16 ships the honest surface a well-behaved client CAN deliver (transport + hidden-h2
discovery + downgrade fingerprint + bounded rapid-reset resilience) and renders the rest `Unavailable` with
empirical proof. The P91 tunnelling feasibility was resolved EMPIRICALLY (`infeasible`) before any oracle was
committed [FORK 1] — the roadmap's P0 gate worked exactly as designed, and P93 right-sized to Branch B. This
is the same honesty discipline as v10 (`Degraded`/`PolicyBlocked`) and v14 (h2-race rejection). The concrete
system is a faithful refinement of the abstract intent; nothing was overclaimed, nothing silently dropped.

**Carried caveat (honest, non-blocking):** the musl reproducible-artifact hash leg runs in CI where the
cross-toolchain is present; the local `--release --target x86_64-unknown-linux-musl` build (default +
h2probe) succeeded and links static-PIE. This is the v4–v15 carried caveat, unchanged.

---
*v16.0 MILESTONE-AUDIT = PASS (HIGH grounding). 11/11 requirements. Default byte-unchanged (sha a7753795…).
Independent security review PASSED. Phases 91–95, commits b875f0a→85c40aa. Ready to ship + close.*
