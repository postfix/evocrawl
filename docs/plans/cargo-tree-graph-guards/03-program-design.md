# Program Design: cargo tree graph guards

## Root cause — proven, not hypothesised

Gate 2 recorded the cause as unconfirmed. It is now confirmed, by reproduction.

`cargo tree` prints local workspace packages with their **absolute manifest path**. Exactly two lines
carry it:

```
evocrawl v0.1.0 (/home/john/go/src/github.com/postfix/evocrawl)
evocrawl-sidecar-proto v0.1.0 (/home/john/go/src/github.com/postfix/evocrawl/proto)
```

Substituting the GitHub runner's checkout path into this machine's output reproduces CI's hash
exactly:

```
/home/runner/work/evocrawl/evocrawl  ->  1e35810fcb79ffd98333f071bff38b2960c96b55f1b0f8843314e33015a40964
CI reported                              1e35810fcb79ffd98333f071bff38b2960c96b55f1b0f8843314e33015a40964
```

The four guards were pinned to **where the repository happened to live**. Not a cargo version
difference, not a rendering quirk, and nothing to do with the dependency graph.

This changes the design: normalising the local path is the necessary fix; dropping the tree drawing
is a secondary robustness improvement. Gate 2's measurement (bare vs `--target`) was same-machine, so
it could never have exposed this — the set matched only because the path did.

## Files

| File | Change |
|---|---|
| `tests/v18_cfg_coverage.rs` | `HEAD_CARGO_TREE_SHA256` -> package-set constant; new derivation; pure controls; one real-dependency control |
| `tests/grpcweb_reflect_cfg_coverage.rs` | same, minus the real-dependency control |
| `tests/h2probe_cfg_coverage.rs` | same |
| `tests/race_cfg_coverage.rs` | same (`V13_CARGO_TREE_SHA256`) |

Nothing under `src/` changes. **None of the four includes `tests/common`** — each is explicitly
"self-contained per test binary" by the existing convention, so the helper is duplicated rather than
shared, matching the surrounding code.

## Types & signatures

```rust
/// Normalise `cargo tree --prefix none` output into a stable PACKAGE SET.
///
/// Three things are removed, in order of importance:
///  1. the absolute manifest path on local workspace packages — this is the actual bug: the guards
///     were pinned to where the repository lived, so they failed on any other checkout;
///  2. the ` (*)` marker cargo appends where it elides an already-printed subtree, so one package
///     cannot appear as two distinct entries;
///  3. ordering and repetition, by sorting and de-duplicating.
///
/// `(proc-macro)` is deliberately KEPT: it is a property of the package, not of the machine.
fn package_set(raw: &str) -> String;

/// The default graph's package set: `cargo tree -e no-dev --prefix none`, normalised.
fn default_graph_package_set() -> String;
```

The constants are **renamed** (`…CARGO_TREE_SHA256` -> `…GRAPH_PACKAGE_SET_SHA256`) so a stale value
cannot be silently carried over — every site must be updated deliberately.

Path normalisation replaces the parenthesised absolute path with a fixed token, e.g.
`evocrawl v0.1.0 (local)`, rather than deleting it: a local package and a registry package of the
same name and version stay distinguishable.

## Call stack

```
cargo_tree_default_graph_byte_unchanged      (one per file, x4)
  default_graph_package_set()
    Command::new(cargo).args(["tree", "-e", "no-dev", "--prefix", "none"])
    package_set(&stdout)
      strip " (*)" suffix
      replace "(<absolute path>)" with "(local)"
      trim, drop blanks, sort, dedupe, join with "\n"
  sha256_hex(...)  ->  assert_eq!  against the file's pinned constant
```

## Test plan

Pure, hermetic, duplicated into each of the four files (no process spawn, so cheap):

- `package_set_ignores_the_checkout_path` — **the regression test for this defect.** The same tree
  rendered with two different absolute repository paths must yield the identical set. This fails
  against today's code, which hashes the path.
- `package_set_ignores_tree_rendering` — two synthetic renderings differing only in drawing
  characters, ordering and `(*)` markers must yield the identical set.
- `package_set_detects_an_added_package` — adding one line changes the set, so the check still
  discriminates.
- `package_set_keeps_proc_macro_marker` — `(proc-macro)` survives normalisation, since it is a
  property of the package rather than the machine.

One real, process-level control, in `v18_cfg_coverage.rs` only (it costs a `cargo tree` invocation):

- `package_set_fires_on_a_real_added_dependency` — the set under `--features persist` differs from
  the default set and contains `redb`. Measured already: the difference is exactly one entry.

Plus: all four `cargo_tree_default_graph_byte_unchanged` tests must pass with their re-taken
constants, and every other test in those four files must pass untouched.

## Least confident decisions

1. **Duplicating the helper into four files.** It matches the stated convention and keeps each binary
   self-contained, but four copies can drift. The alternative — a shared module — would break a
   convention the codebase states explicitly in a comment. Worth challenging.
2. **Keeping `--prefix none` at all.** With the path normalised, the original rendered form would
   probably now be stable too. Dropping the drawing is defence in depth against a *future* rendering
   change rather than a fix for the observed one; it also costs the small strictness loss recorded at
   Gate 2. Reverting to the rendered form with only path normalisation is a legitimate simpler option.
3. **Replacing the path with `(local)` rather than deleting the parenthetical.** Keeps a local and a
   registry package distinguishable, at the cost of one more moving part in the normaliser.
4. **Renaming the constants.** Forces a deliberate update and prevents silently reusing a stale value,
   but touches more lines than strictly necessary.
5. **One real-dependency control rather than four.** Proves the mechanism once; the other three rely
   on the duplicated derivation being identical, which decision 1 already flags as the weak point.

## Security model

Trigger: this changes what a set of guards asserts, and those guards defend the claim that
off-by-default features do not alter the default dependency graph.

- **Entry points.** `cargo tree` stdout, parsed by the normaliser. No untrusted input: the tool and
  the manifest are repository content.
- **Boundaries.** None crossed. No network, no credentials.
- **Assets.** The integrity of the "default graph unchanged" verdict.
- **Threat mechanisms.** (a) *Over-normalisation* — stripping so much that a real dependency change
  no longer registers, producing a guard that agrees everywhere by checking nothing. (b) *Stale
  constant* — carrying over an old value so the guard passes vacuously.
- **Mitigations.** (a) `package_set_detects_an_added_package` and the real-dependency control both
  assert the set still changes when a package enters; the measured `--features persist` difference is
  exactly one entry. (b) The constants are renamed, so a stale value cannot compile through.
- **Audit checks.** The two detection tests must fail if normalisation is ever widened enough to mask
  a package change; they run in the default suite.

No `UNKNOWN` remains.
