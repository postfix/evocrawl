---
phase: 91
title: HTTP/2 transport enablement + feasibility resolution — verification
verdict: passed
---

# Phase 91 — VERIFICATION (independent pass, goal-backward)

Verified against code REALITY (cargo output + test runs), not the summary. Cargo is authoritative for
Rust build/test truth (SMTC LSP capped at Structural for Rust).

## SC1 — H2-01 + H2-02 transport  → **PASS**
| Criterion | Evidence | Verdict |
|---|---|---|
| `h2probe = ["inject", "reqwest/http2"]` OFF by default, pulls `inject` | `Cargo.toml:260`; `default=["jstier2"]` unchanged; `cargo tree --features h2probe` resolves `inject` + `h2` | PASS |
| `rustls_config()` sets ALPN `[h2,http/1.1]` gated; default ClientHello byte-identical | `src/fetch.rs` gated block; nm cfg-coverage: default rlib has no h2probe symbols | PASS |
| version-pinned PAIR on same `rustls_config`, via `inject_as_gated` | `fetch::build_h2_client`/`build_h1_pinned_client` + `Identity::anonymous_with_client`; both route through `inject_as` → `inject_as_gated` (`h2probe_transport` tests) | PASS |
| `HarnessResult` gated owned-`String` version from `response.version()` | `harness.rs:HarnessResult.version` gated; populated at all 6 sites | PASS |
| net-free h2c: codec + `version==HTTP/2.0`; h1-pinned reads `HTTP/1.1` | `h2probe_transport::h2c_codec_and_version_readback_is_http2` + `h1_pinned_leg_reads_back_http11` PASS | PASS |
| ALPN-over-TLS negotiation (dev-dep rustls+ring fixture, no aws-lc) | `h2probe_transport::alpn_over_tls_negotiates_http2` PASS (`HTTP/2.0`) — FORK-2 confirmed; NO CI/manual caveat needed | PASS |

## SC2 — BUILD-31 byte-unchanged + banned-dep  → **PASS**
| Criterion | Evidence | Verdict |
|---|---|---|
| default `cargo tree -e no-dev` sha256 == `a7753795…` | `h2probe_cfg_coverage::cargo_tree_default_graph_byte_unchanged` PASS; `sha256sum` confirmed | PASS |
| nm cfg-coverage 2/2 | `default_rlib_has_no_h2probe_only_symbols` + `negative_control_h2probe_rlib_contains_h2probe_symbols` PASS | PASS |
| no-always-compiled-source-diff guard | `no_always_compiled_source_diff_under_h2probe_cfg` PASS (fetch.rs/harness.rs/idor.rs deltas are 100% h2probe-gated) | PASS |
| banned-dep h2probe clause (permits h2, bans class); race ban untouched | `scripts/banned-dep-gate.sh` PASS; dedicated `H2PROBE_EXTRA_BANNED` (does NOT reuse `RACE_EXTRA_BANNED`); race clause byte-unchanged | PASS |
| inverse firing control (fails on aws-lc-sys, passes h2-present) | `h2probe_synthetic_control` FIRES on `aws-lc-sys`+`tonic`, clean on `{h2,fnv,tokio-util}` | PASS |
| positive membership; `grep aws-lc|-sys` empty | delta == EXACTLY `{fnv, h2, tokio-util}`; grep empty (`banned_dep_gate::build31…` PASS) | PASS |
| clippy == HEAD baseline (0 new) | `--features h2probe` = same 2 inject-baseline warnings; 0 new | PASS |

## SC3 — H2DESYNC-02 feasibility spike  → **PASS (verdict: infeasible)**
| Criterion | Evidence | Verdict |
|---|---|---|
| (i) CL+TE contradiction rejected/overridden (wall proof) | `contradictory_cl_te_is_walled_on_h2` PASS — h2 REJECTS the send (transfer-encoding forbidden); permanent H2DESYNC-04 negative control | PASS |
| (i) CRLF request-line injection walled | `crlf_header_value_injection_is_rejected_by_http_crate` PASS — `http` crate rejects upstream | PASS |
| (ii) self-canary planted + observed, characterized | `self_canary_is_observable_only_as_body_bytes` PASS — observable as inert body bytes only, no reinterpretation | PASS |
| verdict recorded as typed `gate_result` (evaluator set) | SUMMARY.md `gate_result` fence, `verdict: infeasible`, `evaluator: Phase91Runner` | PASS |

**Feasibility verdict: `infeasible`.** The transmit side is walled (h2 rejects connection-specific
headers on send; `http` rejects CRLF; pseudo-headers derived from Request; content-length derived from
body), so the gated client cannot emit caller-influenced request-framing ambiguity. The self-canary is
observable only as inert body bytes. ⇒ **P93 renders the h2→h1 tunnelling family `Unavailable`
(Branch B); no oracle code path is built.**

## Non-goals confirmed absent
- No `src/detect/h2desync/**` module, no family/reserved detectors, no §9.3 rows, no `candidate.rs`
  edit — all correctly deferred to P92/P93/P94/OUT-19.

## Overall verdict: **PASS** — all three success criteria met; feasibility verdict `infeasible`.
