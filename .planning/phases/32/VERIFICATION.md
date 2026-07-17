# Phase 32 — VERIFICATION (BUILD-09 release verification, mechanical half)

**Verdict:** PASS (mechanical: BUILD-09 SC1 + docs SC2) · **Requirements:** BUILD-09 MET · **SC3
(security review + MILESTONE-AUDIT) = deferred to the architect/co-driver close gate — NOT performed
here.**

All command output below is REAL (host: no `x86_64-linux-musl` toolchain). HEAD = `a0741ed`, working
tree clean before the doc edits.

## Per-item pass/fail

| BUILD-09 leg | Result | Evidence |
|---|---|---|
| `cargo tree` no new crate (default) | **PASS** | default graph = 267 crates, byte-stable (sha256 16-hex `a7753795b130fced`) |
| `cargo tree` persist adds only redb | **PASS** | persist = 268 crates; `comm -13` diff = exactly `redb` (sha256 `1b8d6aa23ecc417a`) |
| Cargo.lock / Cargo.toml unchanged | **PASS** | `git diff --quiet HEAD -- Cargo.lock Cargo.toml` → clean |
| `scripts/banned-dep-gate.sh` (default) | **PASS** | "no redb/browser/OpenSSL/native-tls/*-sys in the default graph"; exit 0 |
| `scripts/banned-dep-gate.sh --negative-control` | **PASS (gate FIRES)** | "gate FIRES — banned class detected in the persist graph: redb"; exit 0 |
| `cargo test --test banned_dep_gate` | **PASS** | 3 passed / 0 failed |
| `cargo build -p evocrawl` (default) | **PASS** | Finished (clean) |
| `cargo build -p evocrawl --features persist` | **PASS** | Finished (clean) |
| `cargo build -p evocrawl-sidecar` | **PASS** | Finished (clean) |
| `cargo test -p evocrawl` (default) | **PASS** | **341 passed / 0 failed** |
| `cargo test -p evocrawl --features persist` | **PASS** | **352 passed / 0 failed** |
| send-monopoly neg control (`--features test-bypass`) | **PASS (controls FIRE)** | review03 + evo_send_monopoly both FAIL under test-bypass (= pass condition) |
| musl static-LINK + `ldd`-clean + reproducible artifact | **CI-ONLY — NOT RUN** | `x86_64-linux-musl-gcc` toolchain absent locally; the gate itself marks these SKIPPED. Not claimed as locally verified. |

## Real output

### cargo tree — no new crate (default + persist)
```
$ cargo tree -p evocrawl -e no-dev            | (crate set) → 267 crates
$ cargo tree -p evocrawl -e no-dev --features persist | (crate set) → 268 crates
$ comm -13 <default-set> <persist-set>
redb                     # ← the ONLY crate the persist graph adds (shipped v4); default gained none
$ git diff --quiet HEAD -- Cargo.lock Cargo.toml → clean (no dependency change)
default-graph sha256(16) = a7753795b130fced
persist-graph sha256(16) = 1b8d6aa23ecc417a
```

### banned-dep-class gate + firing negative control
```
$ bash scripts/banned-dep-gate.sh
== BUILD-07 banned-dep-class gate: default evocrawl graph (x86_64-unknown-linux-musl, no-dev) ==
  OK: no redb/browser/OpenSSL/native-tls/*-sys in the default graph.
  (allowlisted) mime
  (allowlisted) mime_guess
  (allowlisted) base64
== musl static-link + ldd + reproducibility: CI-ONLY ==
  SKIPPED here: the x86_64-linux-musl toolchain is absent locally, so the static link and the
  'ldd => not a dynamic executable' + reproducible-artifact checks run in CI ...
PASS: default binary graph carries no banned dependency class (BUILD-07).       [exit 0]

$ bash scripts/banned-dep-gate.sh --negative-control
== NEGATIVE CONTROL: banned-class detector vs the --features persist graph ==
  OK: gate FIRES — banned class detected in the persist graph:
    redb
NEGATIVE CONTROL PASSED: grafting redb (via --features persist) is rejected by the gate.  [exit 0]

$ cargo test -p evocrawl --test banned_dep_gate
test build07_default_graph_carries_no_banned_dependency_class ... ok
test build07_negative_control_gate_fires_on_redb_via_persist ... ok
test build07_gate_script_runs_and_negative_control_fires ... ok
test result: ok. 3 passed; 0 failed
```

### builds (all clean)
```
$ cargo build -p evocrawl                    → Finished `dev` profile
$ cargo build -p evocrawl --features persist → Finished `dev` profile
$ cargo build -p evocrawl-sidecar            → Compiling evocrawl-sidecar v0.1.0 ... Finished
```

### full test suites
```
$ cargo test -p evocrawl                     → 341 passed; 0 failed   (sum over all suites)
$ cargo test -p evocrawl --features persist  → 352 passed; 0 failed
```

### send-monopoly negative controls FIRE (fireable gate)
```
$ cargo test -p evocrawl --features test-bypass --test sec_regression
  test review03_send_monopoly_no_direct_reqwest_in_detect ... FAILED   (fires — detects the bypass)
  test evo_send_monopoly_no_direct_reqwest_in_evo ... FAILED           (evo control also fires)
    panicked: src/detect/harness.rs:937 `pub async fn _bypass_direct_send(...)`  → caught
    panicked: src/evo/execute.rs:235 `pub async fn _evo_bypass_direct_send(...)` → caught
  test result: FAILED. 5 passed; 2 failed
```
The two FAILs under `test-bypass` ARE the pass condition — the source-scan gate genuinely fires on a
compiled-in direct-send bypass. On a normal build both are dead code and the scan PASSES.

## Honest caveats / notes for the close gate

- **musl static-link + `ldd`-clean + reproducible artifact = CI-only, NOT run here.** The
  `x86_64-linux-musl` toolchain (`x86_64-linux-musl-gcc`) is absent on the dev host; the `cargo tree`
  triple-selection resolves from `Cargo.lock` and needs no toolchain, so it IS run. Do not read this
  as a local static-link pass. (v4 verified the link legs locally after installing `musl-tools`; that
  is a separate, prior verification.)
- **smtc Rust-sink detection = 0** (0 findings AND 0 matched sources) — the carried v4 limitation. The
  fireable cargo source-scan (`review03_send_monopoly_no_direct_reqwest_in_detect`, now recursive +
  control-aware, fires under `--features test-bypass`) is the **load-bearing** send-monopoly gate.
- **Docs are black-box-honest:** default path = black-box approximation; opt-in sidecar = higher
  fidelity; operator-gated lifecycle default coverage = **"not assessed"** (never "clean"); the honesty
  contract (no High/Firm without a matched control + witness) is stated, not overclaimed.
- **Security review + MILESTONE-AUDIT NOT performed.** This phase is the mechanical half only. The
  milestone remains **OPEN** until the architect/co-driver runs the independent security review (no
  High/Critical) and the MILESTONE-AUDIT (built system re-read against intent) after the human pause.

## Docs refreshed (SC2)
`docs/ARCHITECTURE.md` (v5 state-aware section), `docs/BUILD.md` (v5 surface + counts + SCHEMA_VERSION),
`README.md` (v5 banner + flags + scanning section), `.planning/codebase/MAP.md` (v5.0 addendum),
`.planning/MILESTONES.md` (v5.0 entry). All consistent with the shipped code and the honest caveats above.
