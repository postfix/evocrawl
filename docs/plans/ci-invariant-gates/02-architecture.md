# Architecture: CI invariant gates

## Fit

Two touch points, deliberately kept apart:

1. **New, additive: `.github/workflows/` + `scripts/`.** The repository has no `.github/` directory
   at all and the remote is `git@github.com:postfix/evocrawl.git`, so GitHub Actions is the provider
   with no migration cost. The workflow itself stays a **thin declarative wrapper**: every check is
   invoked as a script under `scripts/`, never as inline YAML logic. This is the load-bearing
   decision — see Constraints, "verification".
2. **Surgical, existing: the two SMTC-spec call sites in `tests/`.** `tests/idor_integration.rs:459`
   and `tests/xss_integration.rs:401` shell out to `smtc spec run` and collapse three outcomes into
   two. They are the only product-side edit this feature makes.

Everything else the feature touches is already a runnable script with a defined exit code:
`scripts/isolation-gate.sh` (BUILD-06, exit 0 = clean) and `scripts/banned-dep-gate.sh` (BUILD-07,
with `--negative-control`). Neither needs the musl *toolchain* — both call
`cargo tree -p evocrawl --target x86_64-unknown-linux-musl -e no-dev`, and the `--target` flag only
selects a triple to resolve from `Cargo.lock`. Only the static-link + `ldd` leg needs a real musl C
toolchain.

**What this feature must not touch.** `src/lib.rs`, `src/protocol/mod.rs`, `src/detect/mod.rs`,
`src/cli.rs`, `src/main.rs`, and `src/detect/sarif.rs` are diffed against `HEAD` by
`tests/v18_cfg_coverage.rs::no_always_compiled_source_diff_under_v18_cfg`, so any working-tree edit
to them fails that guard. The two files this feature does edit are under `tests/`, which the guard
does not cover — verified against its `ALWAYS_COMPILED_EDITED` list at `tests/v18_cfg_coverage.rs:64`.

## Endpoints

None. This feature adds no route, no service, and no network surface to the product.

## Data

No tables, collections, or persisted records. The only produced artifact is the workflow run's own
pass/fail result and its job summary, owned by GitHub and outside the repository. Nothing is written
back into the tree by CI.

## Flow

Trigger: `push` to `AE` and `pull_request` targeting it. Three jobs run **in parallel**, each
wrapping one script, so total wall time is the slowest job rather than the sum.

```
push / PR
  ├─ job: correctness      -> scripts/ci-correctness.sh
  │     cargo clippy --all-targets                                   (must be 0 warnings)
  │     cargo clippy --all-targets --features jstier4_qjs,jstier2_ts,perf-alloc
  │     cargo test -p evocrawl --no-fail-fast
  │
  ├─ job: invariants       -> scripts/ci-invariants.sh
  │     scripts/isolation-gate.sh
  │     scripts/banned-dep-gate.sh
  │     scripts/banned-dep-gate.sh --negative-control                (proves the gate fires)
  │     cargo test -p evocrawl --test sec_regression
  │     cargo test -p evocrawl --test banned_dep_gate
  │     cargo test -p evocrawl --test v18_cfg_coverage
  │
  └─ job: release-shape    -> scripts/ci-release-shape.sh
        rustup target add x86_64-unknown-linux-musl + musl C toolchain
        cargo build -p evocrawl --release --target x86_64-unknown-linux-musl
        ldd <binary>                                                 (must be "not a dynamic executable")
        cargo build -p evocrawl-sidecar --release                    (separate gnu artifact still builds)
```

Each script prints, as its last lines, one status line per guarantee in a fixed vocabulary —
`PASS`, `FAIL`, or `SKIPPED (<reason>)` — and exits non-zero if any line is `FAIL`. A `SKIPPED` line
is not a failure but is always printed, so a guarantee can never be silently absent.

**The SMTC three-outcome fix.** Today both call sites do:

```
Ok(out)  -> assert output contains "0 finding(s)"     // present-but-degraded lands here and FAILS
Err(_)   -> eprintln!("smtc not found; ...")          // absent degrades gracefully
```

A degraded daemon returns `Ok` with a body carrying `"ok": false` and an `error.code` such as
`timeout`, so it takes the assert branch and fails with wording indistinguishable from a real
send-monopoly violation. The fix splits `Ok` in two: a response that is not a well-formed
`0 finding(s)` **result** but an explicit tool-level error becomes the same graceful, loudly-printed
skip as absence; only a genuine finding fails. On a runner, where `smtc` is not installed, the arm
taken is the absent one — which is correct, and now visibly reported as `SKIPPED (smtc unavailable)`
rather than passing in silence.

## Constraints

- **`cargo fmt --check` cannot be a gate yet.** It currently fails with 1394 diffs across ~170 files.
  Reformatting is blocked behind the expired-baseline guard repair (F-1), which is out of scope here.
  The formatting guarantee is therefore declared **`SKIPPED (blocked on F-1)`** — printed on every
  run, never quietly omitted. This is the one guarantee the feature knowingly does not deliver, and
  Gate 1's limitation about "the guarantees minus one" refers to exactly this.
- **Verification difficulty is the central design risk.** A GitHub Actions workflow cannot be
  executed in this environment, so the YAML wiring is the one part no local witness can prove. The
  mitigation is architectural rather than procedural: all logic lives in `scripts/ci-*.sh`, which run
  locally and are fully witnessable, leaving the workflow a wrapper whose only untested content is
  `runs-on`, triggers, and three `run:` lines. The residual unproven surface is deliberately made as
  small as it can be, and the first real workflow run is the only thing that can close it.
- **Toolchain is pinned** by `rust-toolchain.toml` to `1.96.0` with `rustfmt`, `clippy`, and the musl
  target; CI must honor the file rather than pin its own version, or the gate stops matching what
  maintainers run.
- **The 15-minute budget is not yet proven.** Measured locally, the full suite is minutes when the
  environment is warm, but a cold CI cache compiles the whole dependency graph from scratch. Caching
  is required for the budget to hold, and the budget stays an intent until a real run measures it.
- **Real-Chrome and live-target checks stay out**, per Gate 1. `scripts/real-chrome-tests.sh` remains
  the manual path.
- **No product behaviour changes.** No `Cargo.toml`, no dependency, no feature flag, no default
  dependency-graph impact — the `a7753795…` graph hash is untouched because nothing under `src/`
  changes.

## External

- **GitHub Actions**, on the existing `origin` remote `git@github.com:postfix/evocrawl.git`.
  Requires Actions to be enabled for the repository.
- **Actions consumed:** the standard checkout action and a Rust build cache action, both pinned by
  commit SHA rather than a floating tag, so CI cannot change underneath the project.
- **A musl C toolchain** installed in the `release-shape` job (distribution package), needed only for
  the static-link + `ldd` leg. `cargo-zigbuild` is the documented alternative for hosts lacking it
  and is not required on a runner that can install the package directly.
- **No secrets, credentials, or tokens of any kind.** No environment variable values are consumed;
  the workflow needs no repository secret to run, and nothing is published.

---

**Red team: not triggered.** The plan's one material uncertainty — that the workflow wiring cannot be
executed locally — is resolved structurally rather than by argument: every check is a script with a
direct local witness, and the unwitnessable remainder is reduced to trigger and `runs-on` lines whose
first real run settles them. No consequential assumption remains that an adversarial pre-mortem would
change.
