---
phase: 95
title: Verification — OUT-19 serialization + final gates + determinism + release + docs
verdict: passed
---

# Phase 95 — VERIFICATION

Goal-backward check against the ROADMAP Phase 95 success criteria + acceptance. Every claim is backed
by an executed command (cargo authoritative; SMTC LSP not relied on). Scope: the BUILD + automated-gate
deliverables + docs. The independent milestone-close security review + MILESTONE-AUDIT are driver-run
(explicitly out of scope) and are NOT asserted here.

## SC1 — OUT-19 cross-format serialization + round-trip — PASS
| Criterion | Evidence |
|---|---|
| The v16 h2 findings + the per-family `h2desync` two-axis coverage table serialize across JSON / NDJSON / SARIF 2.1.0 (round-trip) | `tests/h2desync_serialize.rs::h2_findings_and_coverage_render_and_round_trip` — JSON serialize→`from_str::<ScanReport>`→`family_coverage` + findings byte-equal; NDJSON one `kind:"family_coverage"` record per row; SARIF 2.1.0 `$schema`/`version` + `runs[0].properties["evocrawl/family_coverage"]` (4/0) |
| Run-level results populated ONLY by an executed probe, kept SEPARATE from the static build-capability table | `run_level_results_are_separate_from_the_static_coverage_table` — SARIF `results` count == findings; tunnelling (Unavailable, no executed probe) is a static row but NOT a `result`; hidden-h2 is BOTH a result AND a static `NotObserved` row |
| `DiscoveryOnly` renders; `Supported` unreachable (honest h2 ceiling) | same test — `discovery_only` present in NDJSON + SARIF; `supported` asserted ABSENT |
| Reserved families render `Unavailable` when compiled; whole surface absent when `h2probe` off (byte-identical) | `reserved_families_render_unavailable_never_omitted` (every `RESERVED_H2DESYNC_FAMILIES` Unavailable) + nm cfg-coverage 2/2 (default rlib has none of the h2 symbols) |
| Net-free round-trip; default output byte-identical (`#[cfg]` + `skip_serializing_if`) | new test is `#![cfg(feature="h2probe")]`, no network; no always-compiled source touched ⇒ default dep-sha `a7753795…` UNCHANGED |
| CWE ∈ {400, 444}, never 840; SARIF auto-derives CWE helpUris | finding CWE set asserted `{400,444}`; `840` asserted absent from all 3 formats; rule helpUri asserted for downgrade(444)/rapid-reset(400) |
| Credential/PII hygiene — no captured secret reaches any h2 finding output | `credential_pii_hygiene_no_secret_in_any_h2_output` — planted secret/cookie/PII sentinel absent from JSON/NDJSON/SARIF |

## SC2 — SEC-18 (final automated) + BUILD-31 (final) — PASS
| Criterion | Evidence |
|---|---|
| Recursive send-monopoly scan covers `h2desync/**` + the version-seam/burst path; FIRES under test-bypass | `sec_regression` 10/0 (`review03` covers `h2desync/**` path-aware). Under `--features h2probe,test-bypass`: `review03_…` FLAGS `src/detect/h2desync/mod.rs:60` (`_h2desync_bypass_direct_send`); `rapid_reset_burst_body_no_direct_egress` + `h2desync_no_smuggle::no_smuggling_prefix_in_detect` FAIL (controls detected — scans non-vacuous) |
| Burst + version-seam no-new-egress | `rapid_reset_burst_body_no_direct_egress` (green default, fires under test-bypass); ONE gated door unchanged |
| Destructive gating (tunnelling + rapid-reset PolicyBlocked without the flag) | tunnelling = Unavailable (Branch B, no code path); `h2desync_rapid_reset::policy_blocked_without_allow_destructive` (3/0) |
| Credential/PII hygiene; per-request gate denial (out-of-scope/blocklisted fully denied, origin-scoped) | OUT-19 hygiene test above; the shipped gate chain (scope→method→destructive→budget→rate) is unchanged and exercised by `sec_regression` / `sec06_isolation` 3/0 |
| Default `cargo tree -e no-dev` sha256 `== a7753795…` (HARD fail) | `cargo tree -e no-dev \| sha256sum` == `a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34` UNCHANGED |
| Positive h2probe-graph membership (EXACTLY the expected crates); extended-graph banned-dep-class-clean + firing control | `sh scripts/banned-dep-gate.sh` PASS — h2probe delta over default EXACTLY `{fnv, h2, tokio-util}`, `h2 v0.` present, aws-lc/`*-sys` empty; inverse firing control fires on aws-lc-sys; `banned_dep_gate` 11/0 |
| nm cfg-coverage 2/2; clippy 0 new | `h2probe_cfg_coverage` 4/0 (default rlib lacks the h2 markers; h2probe rlib has all); `cargo clippy --features h2probe --lib` == inject baseline (sarif.rs `contains` + inject/budget.rs `unused_mut`), 0 new |

## SC3 — BUILD-32 (determinism + aggregate controls + release + docs) — PASS
| Criterion | Evidence |
|---|---|
| Net-free deterministic suite green (pure verdict/contract fns byte-identical; timing via a fixed seam; server-side h2 fixture codec a dev-dependency only) | `--lib h2desync` 36/0 (5 `contract.rs` verdict-flip tests); `h2desync_detect` 3/0, `h2probe_transport` 3/0, `h2probe_feasibility` 3/0 — all net-free (`h2`/`tokio-rustls`/`bytes` are dev-dependencies, `-e no-dev`-invisible) |
| Aggregate re-run of the per-family firing controls | `h2desync_rapid_reset` 3/0, `h2desync_malformed` 4/0, `h2desync_serialize` 4/0, `banned_dep_gate` 11/0, `sec_regression` 10/0; full `cargo test --features h2probe` — every suite 0-failed |
| `--release --target x86_64-unknown-linux-musl` (default AND `--features h2probe`) ldd-clean static-PIE | BOTH built (exit 0). `ldd target/x86_64-unknown-linux-musl/release/evocrawl` → `statically linked`; `file` → `ELF … static-pie linked … stripped`. h2probe release graph: `h2` present, aws-lc/`*-sys` = 0. **Verified locally** (musl toolchain present: `musl-gcc` + `x86_64-linux-musl-gcc` + `cargo-zigbuild`); the reproducible-byte-hash cross-check remains the CI leg (carried v4–v15 caveat) |
| README + ARCHITECTURE refreshed (HTTP/2 transport, honest ceilings, h2probe-graph dep note) | README §"HTTP/2 transport enablement & honest h2 detection (v16, `h2probe`)" + flag row + prose; stale race-ceiling "h2 is banned" line corrected. `docs/ARCHITECTURE.md` §"v16.0 …" + `h2probe` flag row. Both state the honest ceilings + the h2-only-in-h2probe-graph / default-byte-unchanged / aws-lc-absent dep note |

## Acceptance checklist
- [x] 4 planning artifacts on disk under `.planning/phases/95/` (CONTEXT/PLAN/SUMMARY/VERIFICATION).
- [x] `cargo build` default green; `cargo build --features h2probe` green; `cargo test --features h2probe` green (every suite 0-failed) incl. `h2desync_serialize` 4/0 + all aggregate firing controls.
- [x] Default dep sha UNCHANGED (`a7753795…`); nm cfg-coverage 2/2; no new crate; clippy 0 new; default output byte-identical (no always-compiled source touched).
- [x] musl release build attempted AND SUCCEEDED locally for default + `--features h2probe`; both static-PIE + ldd-clean (toolchain present — reported as verified, not a carried caveat; reproducible-hash leg remains CI).
- [x] README + `docs/ARCHITECTURE.md` refreshed.
- [x] Committed (`git add -A` except pre-existing untracked `.smtc/memories/*`).
- [ ] Independent milestone-close security review + MILESTONE-AUDIT — **driver-run, out of this phase's scope.**

**Verdict: passed** (BUILD + automated-gate deliverables complete; milestone-close audit deferred to the driver).

## Records

```yaml
gate_result:
  record_author: architect
  accountable_owner: architect
  id: G95-VERIFY
  kind: phase_verification
  gates_subject: phase-95-out19-serialization-final-gates-release-docs
  evaluator: Phase95Runner
  verdict: pass
  status: accepted
  method:
    - "OUT-19: h2desync_serialize 4/0 — JSON/NDJSON/SARIF 2.1.0 round-trip; run-level results separate from static build-capability table; DiscoveryOnly present, Supported unreachable; Unavailable when h2probe off; CWE {400,444}"
    - "byte-unchanged: cargo tree -e no-dev sha a7753795… MATCH; default output byte-identical (no always-compiled source touched)"
    - "nm cfg-coverage: h2probe_cfg_coverage 4/0 (2/2)"
    - "BUILD-31: banned-dep-gate.sh PASS — h2probe graph adds EXACTLY {fnv,h2,tokio-util}, aws-lc/*-sys/native-tls/gRPC absent; inverse firing control fires on aws-lc-sys; banned_dep_gate 11/0"
    - "SEC-18 final: sec_regression 10/0 green; _h2_bypass/_h2desync_bypass + burst controls FIRE under h2probe,test-bypass; destructive gating + PII hygiene + per-request gate denial verified"
    - "BUILD-32 determinism: full cargo test --features h2probe every suite 0-failed; pure verdict/contract fns byte-identical; fixed timing seam; server-side h2 fixture codec dev-dependency only"
    - "musl release: default AND --features h2probe both built exit 0; ldd statically linked; file static-pie stripped; h2probe release graph aws-lc/*-sys=0. Verified locally; reproducible-byte-hash cross-check remains CI (carried v4–v15 caveat)"
    - "docs: README + docs/ARCHITECTURE.md refreshed (v16 HTTP/2 transport, honest ceilings, h2probe-graph dep note; stale race 'h2 is banned' line corrected); clippy 0 new (inject baseline)"
    - "driver independent re-verification: dep sha + banned-dep-gate.sh + full h2probe suite re-run green at close"
```
