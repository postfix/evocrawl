---
author: architect
responsible: architect
phase: 118
status: complete
verdict: passed
phase_type: milestone_close
hard_bar: true
security_relevant: true
requirements: [OUT-22, SEC-21, BUILD-37, BUILD-38]
parent_artifacts:
  - .planning/phases/118/SUMMARY.md
---

# Phase 118 — Verification (the AUTHORITATIVE v20 close battery)

**Verdict: `passed`.** Every locked invariant re-asserted green with captured evidence. This is the
milestone's authoritative re-assertion; each gate output is verbatim.

## BUILD-37 — DEFAULT dep-graph byte-stability

```
$ cargo tree -e no-dev | sha256sum
a7753795b130fcedf4d01ed4c55d0acccba70f739664c5faa04910406e0c6f34  -
```
== `a7753795…` (UNCHANGED). Tier: DECISION-GRADE (byte-exact).

```
$ git diff --stat Cargo.lock
(empty)                       # DEFAULT Cargo.lock diff EMPTY
$ git diff --stat Cargo.toml proto/Cargo.toml sidecar/Cargo.toml
 Cargo.toml | 6 ++++++        # ONLY the pre-existing P112 `dom-xss = []` feature + its comment
                              # (verified: git diff Cargo.toml = the dom-xss feature block only)
                              # proto/Cargo.toml + sidecar/Cargo.toml: NO diff. NO new dependency.
```

nm cfg-coverage (all dom-xss symbols) + negative control:
```
$ cargo test --test dom_xss_cfg_coverage
test result: ok. 2 passed; 0 failed        # default rlib has NONE of firm_flow_count/gadget_firm_count/
                                           # DOM_XSS_TAINT_SOURCES; --features dom-xss rlib has ALL (non-vacuous)
```

banned-dep-class gate + `.rodata`/byte-unchanged-default source-diff guard:
```
$ cargo test --test banned_dep_gate
test result: ok. 15 passed; 0 failed
$ cargo test --test v18_cfg_coverage        # the always-compiled source-diff guard (sarif.rs) — strips
test result: ok. 6 passed; 0 failed         #   the new #[cfg(any(dom-xss,sidecar))] region; default unchanged
$ sh scripts/banned-dep-gate.sh   → banned-dep-gate.sh OK
$ sh scripts/isolation-gate.sh    → isolation-gate.sh OK   # (also ran ldd on the release musl binary)
```
Zero new default-graph crate; banned-dep-class + isolation + `.rodata`-guard hold. **BUILD-37 PASS.**

## DEFAULT byte-identity

```
$ cargo test        (default features)
PASS=414 FAILED_BINARIES=0        # baseline 411 + 3 additive net-free (2 report render/byte-identity
                                  # unit tests + 1 core-half absorb E2E); the 2 two-axis integration
                                  # tests are #[cfg(dom-xss/sidecar)]-gated (not in the default suite)
```
DEFAULT output has NO DOM §9.3 rows — proven by:
- `report::tests::empty_dom_capabilities_are_skip_omitted_default_byte_identical` (DEFAULT): an empty
  `dom_capabilities` carrier is omitted from JSON AND NDJSON (no `dom_capabilities` key, no
  `dom: capability` record).
- SARIF: the `evocrawl/dom_capabilities` property is `#[cfg(any(dom-xss,sidecar))]`-gated ⇒ NOT COMPILED in
  the default binary; the v18 source-diff guard proves `sarif.rs`'s default-compiled source == HEAD.
- `tests/dom_xss_two_axis_output.rs` under DEFAULT: 0 tests (whole file cfg'd out).
**DEFAULT byte-identity PASS.**

## OUT-22 — two-axis §9.3 under dom-xss/sidecar

```
$ cargo build --features dom-xss   → Finished (compiles)
$ cargo test  --features dom-xss
DOMXSS_PASS=424 FAILED_BINARIES=0        # baseline 419 + 5 (2 report + 1 core-half + 2 two-axis integration)
$ cargo test --features dom-xss --test dom_xss_two_axis_output
test result: ok. 2 passed; 0 failed
```
`net_free_e2e_two_axis_renders_across_json_ndjson_sarif` asserts, in ALL THREE formats:
- **CAPABILITY axis** — families `shadow-dom`(NotObserved) / `settle`(Degraded) / `trusted-types`(NotObserved)
  each present; NDJSON emits one `dom: capability` record per row; JSON carries `dom_capabilities`; SARIF
  carries the `evocrawl/dom_capabilities` PropertyBag (3 rows).
- **FIDELITY axis** — `xss: taint` present (NDJSON/SARIF label; JSON `taint_flows` carrier), tiered Firm +
  Tentative; SARIF one result per flow. `xss: taint` NEVER collapses into `structural`/`execution`.
- **Honesty** — no `not_present`/`NotPresent` token in any format; no minted marker / P117 anchor byte leaks.
Sample NDJSON capability record shape (from the render): `{"kind":"dom: capability","family":"shadow-dom",
"status":"NotObserved","reason":"…"}`. **OUT-22 PASS.**

## SEC-21 — egress + safety

```
$ cargo test -p evocrawl-sidecar
test result: ok. 9 passed; 0 failed        # incl. sec21_consolidated_url_allowed_denial_suite
                                           # (file: / pushState-offscope / web-component / clobbered-form
                                           #  POST — all denied w/o --allow-destructive; gate order
                                           #  file:→scope→destructive-URL→method; scope dominates even
                                           #  WITH allow_destructive) + the 4 per-phase denial witnesses
$ cargo test -p evocrawl-sidecar-proto anchor_never_serializes_marker_bytes
test tests::anchor_never_serializes_marker_bytes ... ok        # marker/anchor hygiene (P117 redaction)
$ cargo test --test sec_regression review03_send_monopoly              (DEFAULT)
test result: ok. 1 passed        # control excluded ⇒ PASS
$ cargo test --features test-bypass --test sec_regression review03_send_monopoly
test review03_send_monopoly_no_direct_reqwest_in_detect ... FAILED     # FIRES (non-vacuous)
```
Core half (`src/evo/**`) issues no HTTP (stdio-IPC; send-monopoly scan covers it). Per-sequence context
isolation proven by the P113 `#[ignore]` real-Chrome E2E (carried). **SEC-21 PASS.**

## BUILD-38 — determinism + release

Net-free E2E witness: `tests/dom_xss_two_axis_output.rs` (2/2, net-free, no Chrome) +
`net_free_core_half_absorbs_both_axes_and_maps_honestly` (real `absorb` over proto responses, net-free).

Every real-Chrome test partitioned `#[cfg(feature="sidecar")]` + `#[ignore]`:
```
$ grep -rc 'ignore = "requires real Chrome…' tests/   → 19 real-Chrome tests, ALL #[ignore]
# no sidecar-gated real-Chrome test lacks #[ignore]; none compile/run in the DEFAULT suite (cfg-gated)
```

musl static-PIE release — ldd-clean (default + dom-xss + dom-xss,sidecar; the `evocrawl` binary, whose
`sidecar`/`dom-xss` features add NO dependency; the GNU `evocrawl-sidecar` browser worker is the separate
self-containment breaker, out of the musl release by design):
```
$ cargo build --release --target x86_64-unknown-linux-musl                       → Finished
$ cargo build --release --target x86_64-unknown-linux-musl --features dom-xss     → Finished
$ cargo build --release --target x86_64-unknown-linux-musl --features dom-xss,sidecar → Finished
# each config (distinct BuildID):
$ ldd  target/x86_64-unknown-linux-musl/release/evocrawl   → "statically linked"   (all 3 configs)
$ file target/x86_64-unknown-linux-musl/release/evocrawl   → ELF 64-bit … static-pie linked, stripped
```
(NOTE: musl static-PIE reports `ldd: statically linked` + `file: static-pie linked` — the expected clean shape.)

clippy 0 NEW:
```
$ cargo clippy               → 1 warning
$ cargo clippy --features dom-xss → 1 warning
# the ONLY warning is PRE-EXISTING src/detect/sarif.rs:171 (`seen.iter().any(...)` in the rule-dedup loop,
# UNTOUCHED by P118 — my additions land at sarif.rs:255+). No new code (report.rs/crawl.rs/sarif.rs
# dom_capabilities) warns. 0 NEW.
```
**BUILD-38 PASS.**

## Docs (SC5)

README.md (`### Deep DOM-XSS (v20)` + `dom-xss`/`sidecar` feature-flag lines), `docs/ARCHITECTURE.md` (v20
deep-DOM-XSS bullet: four axes + two-axis §9.3 + anchor hygiene), `.planning/codebase/MAP.md` (v20.0 addendum)
— refreshed with honest statuses, dom-xss/sidecar gating, fidelity vocab; no overclaim. **PASS.**

## Verdict

| Criterion | Result | Tier |
|---|---|---|
| OUT-22 two-axis §9.3 (JSON/NDJSON/SARIF) | PASS | DECISION (tests + samples) |
| SEC-21 consolidated denial + monopoly + anchor | PASS | DECISION |
| BUILD-37 sha/lock/nm/banned/rodata/no-new-dep | PASS | DECISION-GRADE (byte-exact sha) |
| BUILD-38 net-free E2E + #[ignore] + musl + clippy | PASS | DECISION |
| Docs refresh | PASS | STRUCTURAL |

**Phase 118 `passed`. v20.0 BUILD COMPLETE (all 7 phases 112–118 done + verified). No gaps.**
