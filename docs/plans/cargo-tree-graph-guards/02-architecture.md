# Architecture: cargo tree graph guards

## Fit

Four test files, one identical defect in each:

| File | Constant | Invocation |
|---|---|---|
| `tests/v18_cfg_coverage.rs` | `HEAD_CARGO_TREE_SHA256` (`:53`) | `cargo tree -e no-dev` (`:198`) |
| `tests/grpcweb_reflect_cfg_coverage.rs` | `HEAD_CARGO_TREE_SHA256` (`:44`) | same (`:176`) |
| `tests/h2probe_cfg_coverage.rs` | `HEAD_CARGO_TREE_SHA256` (`:42`) | same (`:150`) |
| `tests/race_cfg_coverage.rs` | `V13_CARGO_TREE_SHA256` (`:37`) | same (`:143`) |

Each runs `cargo tree -e no-dev`, hashes the raw stdout, and compares to a constant recorded on a
developer machine. All four assert the same property with the same mechanism, so the change is one
shape applied four times.

Nothing under `src/` changes. No `Cargo.toml`, no dependency, no feature — the default dependency
graph and the shipped binary are untouched by construction.

**Not in scope:** `scripts/banned-dep-gate.sh` and `scripts/isolation-gate.sh`. They read the same
`cargo tree` output but *grep it for forbidden crate names* rather than hashing the whole rendering,
and both PASSED on the clean machine in the same run that failed all four of these. They are the
in-house proof that the fix direction works.

## Endpoints

None.

## Data

No tables or persisted records. Each guard reads process output at test time and compares it to a
compiled-in constant.

## Flow

```
cargo_tree_default_graph_byte_unchanged  (x4, one per file)
  current:  cargo tree -e no-dev  ->  sha256(raw stdout)          -> compare to pinned constant
  proposed: cargo tree -e no-dev --prefix none
              -> strip the trailing " (*)" dedup marker
              -> sort, de-duplicate            = the PACKAGE SET
              -> sha256(that)                  -> compare to pinned constant
```

`--prefix none` drops the tree-drawing characters and the nesting; sorting and de-duplicating drops
ordering and repetition. What survives is one line per distinct `name vX.Y.Z` — which is precisely
the thing the promise is about.

**Measured, not assumed:**

- **The set is invariant under a rendering change that breaks the current form.** Bare
  `cargo tree -e no-dev` and `--target x86_64-unknown-linux-gnu` produce *different* rendered hashes
  (`a7753795…` vs `b3fb7c1e…`) but the *identical* package set (`e1b1e916…`, 280 packages).
- **The set still detects a real change.** Under `--features persist` the set differs, and the diff
  is exactly one line: `> redb v4.1.0`.
- **Genuine target-scope differences still show.** `--target all` yields 337 packages and a different
  set, correctly.

The first bullet is the load-bearing one: it demonstrates on this machine that the fragile part is
the rendering, and that removing it leaves the assertion intact.

## Constraints

- **This cannot be fully verified here.** The failure is machine-dependent by nature; the only place
  the fix is truly confirmed is an automatic run on a clean machine. The design compensates by
  isolating the fragile input rather than by guessing at the cause — see the next constraint.
- **The fix must not depend on diagnosing the tool.** The reason one machine renders differently is
  still unconfirmed (the logs never print a tool version). A fix that assumed a specific cause would
  survive only until the next tool update. Removing the dependence on rendering is robust regardless
  of which rendering detail differed.
- **Four constants must be re-recorded**, and their new values must be computed identically. A guard
  left on the old form keeps the build red, so a partial landing is not useful.
- **Strictness is deliberately reduced in one narrow respect.** The package set does not encode
  *how* packages relate. A change that rearranged the dependency structure without adding or removing
  any package would no longer be caught. Judgement: the promise these guards defend is about which
  crates enter the default build — the four failure messages all say "must not touch the default
  dependency graph" in that sense — and the two name-based gates that already work assert even less
  than a set does. The strictness lost is not strictness anyone was relying on.
- **Each guard must be shown to still fail on a real change**, per the success metric; a green
  build achieved by checking nothing is the failure mode to avoid.
- **The `(*)` dedup marker must be stripped** before de-duplicating, or the same package can appear
  as two distinct lines depending on where the tree chose to elide it.

## External

- **`cargo`** is the only external tool, already required by every one of these tests.
- No network, no credentials, no new dependency, no action or workflow change.
- The result is confirmed by the existing CI added in `ci-invariant-gates`; this feature adds no new
  build wiring.

---

**Red team: not triggered.** The one consequential assumption — that a package-set comparison is both
stable where the rendered form is not, and still able to detect a real change — was measured on this
machine in both directions rather than argued. The residual risk (that the clean machine differs for
some reason beyond rendering) is named in the constraints and is settled by the next automatic run,
which is also the only place it could ever be settled.
