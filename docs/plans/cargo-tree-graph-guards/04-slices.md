# Vertical slices: cargo tree graph guards

Two slices. The change is one shape applied four times, so the split is: get the shape right and
prove it once, then replicate it. Splitting per-file beyond that would produce three slices whose
only difference is which constant they re-take.

| Slice | Outcome | Dependencies | Exact files | Direct witness | Test prerequisites | Temporary artifacts | Visible review triggers |
|---|---|---|---|---|---|---|---|
| 1 | Tracer bullet: one guard compares a checkout-path-independent package set, with the regression proven | none | tests/v18_cfg_coverage.rs | Run: cargo test -p evocrawl --test v18_cfg_coverage — expect every existing test to pass plus package_set_ignores_the_checkout_path, package_set_ignores_tree_rendering, package_set_detects_an_added_package, package_set_keeps_proc_macro_marker and package_set_fires_on_a_real_added_dependency. Falsification: hash the same dependency listing under two different repository paths the OLD way and confirm the two hashes differ, then the NEW way and confirm they match — the old form is what the build machine actually rejected | Rust toolchain 1.96.0; cargo able to resolve the workspace | none | Adversarial — the normaliser parses tool output and must not be widened enough to mask a real package change |
| 2 | All four guards agree across machines, and the whole default suite is green | 1 | tests/grpcweb_reflect_cfg_coverage.rs, tests/h2probe_cfg_coverage.rs, tests/race_cfg_coverage.rs | Run: cargo test -p evocrawl --test grpcweb_reflect_cfg_coverage --test h2probe_cfg_coverage --test race_cfg_coverage — expect all to pass with their renamed, re-taken constants. Then run the full default suite and expect no regression against the recorded 414 passed / 0 failed baseline. Deferred to the next push: that all four now agree on a clean machine | Slice 1 merged | none | Security — this completes a change to what four dependency-graph guards assert, and the audit covers all four together rather than one at a time |

**Red team: not triggered.** The cause is proven by reproduction rather than assumed, the fix is a
bounded substitution on the two lines that carry the checkout path, and both slices carry executable
witnesses — slice 1 including a falsification that demonstrates the old form failing and the new form
passing on the same input. The one genuinely open question, whether a clean machine now agrees, is
settled by the next automatic run and is stated rather than claimed.

**Note on the deferred half.** Unlike the previous two features, the deferred confirmation here is
*low* risk: the build machine's exact fingerprint has already been reproduced locally, so what the
next run confirms is a prediction we can already compute rather than an unknown.

**Carried forward from Gate 3, unchanged.** The weakest point of this design is four duplicated
copies of the same helper, kept that way because each of these files states it is deliberately
self-contained per test binary and none of them includes the shared test module. If the copies ever
drift, the guards stop asserting the same thing without anything failing.
