---
author: Phase20Runner
responsible: architect
phase: 20
phase_type: implementation
status: complete
hard_bar: true
security_relevant: true
design_fork: false
parent_artifacts: .planning/phases/20/PLAN.md, .planning/phases/20/CONTEXT.md
---

# Phase 20 Summary — Release, determinism suite & hardening (BUILD portion, steps 1-5)

**Verdict: PASSED.** All 4 ROADMAP Phase-20 criteria met. The evo send-monopoly source-scan is
HARDENED to cover ALL of `src/evo/**` (incl. `sidecar_executor.rs`) and stays fireable; a new
high-throughput gate test proves scope/method/destructive/budget/rate hold under concurrent evo
egress; the full EvoCrawl-nodt ablation is a repeatable release metric (multi-step delta = 1);
`xss: execution` now surfaces end-to-end from the sidecar into report/finding fidelity; the stripped
static-musl release builds `ldd`-clean with an audited `cargo tree`, and the Tier-5 sidecar builds as
a separate gnu artifact. Default gate: **221 tests green (215 baseline + 6 new), zero regressions.**

The milestone CLOSE (security review + docs-refresh confirmation + MILESTONE-AUDIT) is left to the
lead per the PLAN — NOT performed here. No git commit performed.

## Per-criterion status (ROADMAP Phase 20)

| # | Criterion | Status | Evidence |
|---|-----------|--------|----------|
| 1 | send-monopoly SMTC spec HARDENED + re-run against final code (fails if any `evo::` symbol reaches request-send outside the gate module, fireable by a negative control); a test shows scope/rate/destructive/budget hold under **high-throughput evo** (SEC-05) | **PASS** | `evo_send_monopoly_no_direct_reqwest_in_evo` now recurses `src/evo/**` + asserts coverage of `sidecar_executor.rs`/`default_executor.rs`/`execute.rs`; PASSES clean, FAILS under `--features test-bypass` (fires). New `high_throughput_egress_all_gates_hold_under_load` (see numbers below). SMTC spec runs `ok:true, 0 findings` but `find_sinks matched=0` (LSP degraded) — source-scan is the load-bearing proof (documented). |
| 2 | deterministic, network-free suite passes end to end incl. a **full EvoCrawl-nodt ablation**; integration resets fixture state OR drives evo off canned/recorded responses (BUILD-07, RT:MAJOR-7) | **PASS** | 221 deterministic tests green; new `full_nodt_ablation_release_metric_is_repeatable` runs both fixtures ON/OFF and asserts REPEATABILITY (stateless fixtures = canned responses). Ablation numbers below. |
| 3 | release build = stripped **single static musl binary** (`ldd` clean, `Cargo.lock` audited, no new default C/TLS/browser dep); Tier-5 sidecar builds as a separate artifact (BUILD-06/07) | **PASS** | `cargo zigbuild -p evocrawl --release --target x86_64-unknown-linux-musl` → static/stripped/`ldd`-clean; `cargo tree -p evocrawl` shows only pure-Rust `openssl-probe`; `cargo build -p evocrawl-sidecar --release` = separate gnu artifact; `scripts/isolation-gate.sh` PASS + negative control FIRES. |
| 4 | user + contributor docs updated for evolutionary crawling (`--evo`, seed/generations, `--evo-submit-forms`, `--evo-max-requests`, `--sidecar`, honest-fidelity notes) | **PASS** | README (+ Tier-5 sidecar section + isolation invariant + updated fidelity), `docs/ARCHITECTURE.md` (shipped-sidecar hybrid substrate + isolation invariants), `docs/BUILD.md` (reproducible release cmd + separate-sidecar build + v3 test list + v3 invariant checks). Docs guard green. |

## What shipped (by file)

**Step 3 — `xss: execution` surfaced end-to-end (report layer only; detectors untouched):**
- `src/report.rs` — new `ExecutionXssRecord { url, detail }`; `EvoProvenance.execution_xss`
  (`#[serde(default, skip_serializing_if = "Vec::is_empty")]`, folded into `is_empty()`);
  `EvoRunFidelity::for_surface` promotes `xss → Execution` when `execution_xss` is non-empty (else
  `Structural`); `FindingFidelity::derive` promotes an `xss` finding to `Execution` only on a page the
  sidecar confirmed (`evo_xss_execution_match`); human-summary prose reflects the tier honestly.
- `src/detect/mod.rs` — scan-summary prose reflects `Execution` vs `Structural` honestly.
- `src/crawl.rs` — `EsmOutput.execution_xss`; the sidecar branch maps `exec.execution_xss()` into it;
  `apply_esm_batch` aggregates into `report.evo.execution_xss` (deduped).

**Step 1 — send-monopoly hardening + high-throughput gate:**
- `tests/sec_regression.rs` — `collect_rs_files` recurses `src/evo/**`; the evo scan now covers every
  `.rs` under evo and asserts the load-bearing files are scanned; still fireable under `test-bypass`.
- `tests/evo_egress.rs` — `high_throughput_egress_all_gates_hold_under_load` (+ `shared_harness`).

**Step 2 — full nodt ablation release metric:**
- `tests/evo_value_gate.rs` — `full_nodt_ablation_release_metric_is_repeatable` (single + multi-step
  fixtures, ON/OFF, repeatability assertions) + the deterministic `xss: execution` e2e test.

**Step 3 unit coverage:** `tests/evo_value_gate.rs::xss_execution_surfaces_end_to_end_via_stub_sidecar`;
`src/report.rs` unit tests `evo_run_fidelity_default_path_is_structural`,
`evo_run_fidelity_promotes_to_execution_with_sidecar_xss`,
`finding_fidelity_xss_execution_only_on_confirmed_page`.

**Step 4 — docs:** `README.md`, `docs/ARCHITECTURE.md`, `docs/BUILD.md`.

## High-throughput gate result (REAL)

```
HIGH-THROUGHPUT GATE: budget 400→50/50 sent=50; scope+method+destructive denied 0-sent; rate 20@50/s in 383ms (>= 190ms)
```
- **Budget:** 400 concurrent GET submits through one shared `Harness` (budget 50); EXACTLY 50 succeed
  and the fixture server received EXACTLY 50 (atomic budget gate never overruns under load, no bypass).
- **Scope:** 100 concurrent out-of-scope submits → all `OutOfScope`, 0 reached the in-scope server.
- **Method + destructive-URL:** 100 concurrent default-deny POSTs → all `MethodDenied`; a
  `/account/delete` GET → `DestructiveUrl`; 0 sent, budget untouched.
- **Rate:** 20 concurrent submits at 50/s completed in 383 ms ≥ the 190 ms GCRA-spacing floor — the
  per-host limiter genuinely serialized the concurrent burst.

## Full nodt ablation (REAL release metric)

```
FULL NODT ABLATION (release metric):
	single-step: ON=1 OFF=1 delta=0 (repeat ON=1 OFF=1)
	multi-step : ON=1 OFF=0 delta=1 (repeat ON=1 OFF=0)
```
- **Multi-step delta = 1** — dependency tracking reaches the reveal-ordered `/deep2` deep state the
  dep-blind arm structurally cannot (the headline release metric; dep-tracking earns its keep).
- **Single-step delta = 0** — expected/honest null (the deep link is revealed by the first filled
  submit regardless of the reveal-map loop); recorded, not hidden.
- **Repeatable:** the fixtures are stateless (each handler is a pure function of the request body — the
  "canned/recorded responses" arm of RT:MAJOR-7) and the GA is fixed-seeded, so every arm's re-run is
  byte-identical (asserted).

## `xss: execution` end-to-end proof (REAL, deterministic)

```
XSS:EXECUTION E2E — default xss=Structural, sidecar xss=Execution, execution_xss records=1
```
`crawl --evo` over the fixture on the **default** no-browser path → `evo_fidelity.xss = Structural`,
`execution_xss` empty. The same crawl with `--sidecar` pointed at the committed **stub sidecar**
(canned `xss_execution: true`, deterministic — NOT Chrome) → `evo_fidelity.xss = Execution`,
`execution_xss` has 1 record, and `detect::run_scan` carries the same `Execution` label on its
surface. The report layer promotes fidelity; detectors are untouched; default path stays `structural`.
The REAL-Chrome confirmation remains the out-of-band `#[ignore]` `--features sidecar` acceptance (P19).

## Reproducible release build (REAL)

```
$ cargo zigbuild -p evocrawl --release --target x86_64-unknown-linux-musl
    Finished `release` profile [optimized] target(s) in 25.87s
$ file target/x86_64-unknown-linux-musl/release/evocrawl
… ELF 64-bit LSB executable, x86-64, …, statically linked, stripped   (5.75 MB)
$ ldd  target/x86_64-unknown-linux-musl/release/evocrawl
	not a dynamic executable
$ cargo tree -p evocrawl --target x86_64-unknown-linux-musl -e no-dev | grep -iE 'chromiumoxide|openssl-sys|native-tls|-sys'
	(none — zero browser/OpenSSL/native-tls/*-sys)
$ cargo tree -p evocrawl … | grep -i openssl
	│   │   │   │   ├── openssl-probe v0.2.1   (pure-Rust CA-path finder — allowed)
# separate Tier-5 sidecar artifact (gnu):
$ cargo build -p evocrawl-sidecar --release
$ file target/release/evocrawl-sidecar
… ELF 64-bit LSB pie executable, …, dynamically linked, …, stripped
```
**Reproducibility:** pinned `1.96.0` toolchain + committed `Cargo.lock` + the deterministic release
profile (`codegen-units=1`, fat LTO, `panic=abort`, strip) make the artifact stable across rebuilds
on the same toolchain; residual cross-machine non-determinism is absolute build paths (mitigate with
`--remap-path-prefix` + `SOURCE_DATE_EPOCH`). The workspace `Cargo.lock` DOES include the sidecar's
`chromiumoxide` — expected + correct; the audited invariant is the DEFAULT binary GRAPH (`cargo tree
-p evocrawl` + `ldd`), not lock minimality. `grep -c 'name = "reqwest"' Cargo.lock` stays `1` (the
sidecar reuses the same reqwest 0.13 — deduped).

## SMTC spec re-run (honest record)

```
$ smtc spec run --spec-file "$(pwd)/.smtc/analyzers/send-monopoly.yaml"
  ok: true   summary: spec `send-monopoly`: 0 finding(s)
  trace.steps: find_sinks matched=0 filtered=0 ; trace_paths matched=0 filtered=0
```
The spec executes (ok, 0 findings) but `find_sinks matched=0` — the SMTC indexer/LSP is DEGRADED this
environment and did NOT resolve the Rust `send`/`execute` call-sites, so "0 findings" is NOT positive
proof. As the CONTEXT anticipated, the **fireable source-scan tests carry the enforcement** meanwhile
(`review03_...`, `evo_send_monopoly_...`: PASS clean, FAIL under `--features test-bypass`).

## Verification commands + REAL results

| Check | Command | Result |
|-------|---------|--------|
| Default test gate | `cargo test -p evocrawl` | **221 passed / 0 failed / 0 ignored** (215 + 6 new) |
| High-throughput gate | `cargo test -p evocrawl --test evo_egress high_throughput` | pass (numbers above) |
| Full nodt ablation | `cargo test -p evocrawl --test evo_value_gate full_nodt_ablation` | pass; multi-step delta=1, repeatable |
| xss:execution e2e | `cargo test -p evocrawl --test evo_value_gate xss_execution` | pass; default=Structural, sidecar=Execution |
| send-monopoly (clean) | `cargo test -p evocrawl --test sec_regression evo_send_monopoly` | pass |
| send-monopoly (bypass) | `cargo test -p evocrawl --features test-bypass --test sec_regression evo_send_monopoly` | **FAILED (fires)** |
| Static musl release | `cargo zigbuild -p evocrawl --release --target x86_64-unknown-linux-musl` + `ldd` | `not a dynamic executable`, stripped |
| cargo tree audit | see above | zero browser/OpenSSL/native-tls/`*-sys` (only openssl-probe) |
| Sidecar artifact | `cargo build -p evocrawl-sidecar --release` | separate gnu binary |
| Isolation gate | `scripts/isolation-gate.sh` | PASS (exit 0) |
| Isolation negative control | graft chromiumoxide → gate | FAIL (exit 1) → revert → PASS |
| jstier4_qjs build | `cargo build -p evocrawl --features jstier4_qjs` | clean |
| clippy | `cargo clippy -p evocrawl --tests` | zero NEW warnings in touched files |
| docs guard | `cargo test -p evocrawl --test docs_guard` | 2 passed |

New deterministic tests (6): `report::tests::evo_run_fidelity_default_path_is_structural`,
`report::tests::evo_run_fidelity_promotes_to_execution_with_sidecar_xss`,
`report::tests::finding_fidelity_xss_execution_only_on_confirmed_page`,
`xss_execution_surfaces_end_to_end_via_stub_sidecar`,
`full_nodt_ablation_release_metric_is_repeatable`, `high_throughput_egress_all_gates_hold_under_load`.

## Standing invariants (final verification)

| Invariant | Status | Evidence |
|-----------|--------|----------|
| Default static musl (`ldd`-clean) | HOLDS | `not a dynamic executable` (release, default features) |
| `cargo tree -p evocrawl` browser/OpenSSL/native-tls/`*-sys`-free | HOLDS | only pure-Rust `openssl-probe` |
| rustls-only | HOLDS | `grep name="reqwest"` = 1; no openssl-sys/native-tls/aws-lc/boring |
| send-monopoly source-scan passes + fires under `test-bypass` | HOLDS | hardened over all `src/evo/**`; bypass FAILs |
| High-throughput gate holds (scope/method/destructive/budget/rate) | HOLDS | new test, numbers above |
| evo-off + default path byte-identical | HOLDS | `execution_xss` is additive/skip-if-empty; `empty_evo_is_omitted_from_json` + `candidate_extractor_ignores_evo_provenance` green; 215 baseline unchanged |
| Seeded determinism byte-identical | HOLDS | `coordinator_determinism_fixed_seed_byte_identical` green; ablation arms repeatable |
| builds default + jstier4_qjs | HOLDS | both build clean |
| clippy zero-new-warnings | HOLDS | fixed the one new warning (`matches!(…, Ok(_))` → `.is_ok()`); remaining warnings pre-existing |
| isolation gate + negative control fire | HOLDS | gate PASS; graft → FAIL (exit 1) → revert → PASS |
| docs match HEAD + docs guard green | HOLDS | README/ARCHITECTURE/BUILD updated; guard 2 passed |

## Residual limitations

- **SMTC spec degraded:** the `.smtc/analyzers/send-monopoly.yaml` structural run resolves 0 sinks
  (`find_sinks matched=0`) while the SMTC LSP/indexer is down — not positive proof. Re-run when SMTC
  is healthy; until then the fireable source-scan tests are the enforcement.
- **`xss: execution` deterministic proof rides the STUB sidecar** (canned `xss_execution: true`), which
  is the right choice for the default gate. The REAL-Chrome confirmation is the P19 out-of-band
  `#[ignore]` `--features sidecar` acceptance — unchanged this phase.
- `smtc spec run` requires an ABSOLUTE `--spec-file` path in this environment (a relative path yields
  "No such file or directory"); documented in the BUILD.md invariant block.

## Notes
- Do NOT git commit (lead verifies + commits). Milestone CLOSE (security review, docs-refresh
  confirmation, MILESTONE-AUDIT) intentionally left to the lead per the PLAN.
- All build/test/ablation/ldd/tree output above is REAL captured output — nothing fabricated.
