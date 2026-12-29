# Slices: Secret exposure detection

Build order. Every witness below is **written to fail against the code as it stands** — none of this
exists yet, and each row says why its witness fails today. Every planted credential is synthetic
fixture data, never a real key.

| Slice | Outcome | Dependencies | Exact files | Direct witness | Test prerequisites | Temporary artifacts | Visible review triggers |
|---|---|---|---|---|---|---|---|
| 1 | Tracer bullet: a credential planted in an inline script is found during the crawl and appears in the SARIF report, while never appearing in the request snapshot or in debug output | none | `Cargo.toml`, `src/secretscan/mod.rs`, `src/lib.rs`, `src/report.rs`, `src/crawl.rs`, `src/detect/mod.rs`, `tests/v18_cfg_coverage.rs`, `tests/secretscan_tracer.rs` | Run: `cargo test -p evocrawl --features secretscan --test secretscan_tracer` — a fixture serves HTML with one `ghp_`-shaped token inline; expect `sarif_contains_the_credential` to find it verbatim in the SARIF message, `request_snapshot_never_contains_the_credential` and `debug_never_prints_the_credential` to pass. Then `cargo test -p evocrawl --test v18_cfg_coverage` — the source-diff guard must PASS, proving every edit to an always-compiled file is default-inert. Then `cargo clippy --all-targets --features secretscan -- -D warnings -A clippy::manual_contains` clean, and `cargo test -p evocrawl` (feature off) unchanged. **Fails today: the feature, the module and the surface field do not exist — it will not compile.** | `cargo` 1.96.0, `cargo clippy` 0.1.96 | none | Security — this is the first slice that puts a credential into an output, so S2 (leak into a channel nobody decided about) must be audited here, not later |
| 2 | A provider is reported Firm only when its own structural validator passes; a signature-shaped value that fails validation is reported lower | 1 | `src/secretscan/providers.rs`, `src/secretscan/mod.rs`, `tests/secretscan_providers.rs` | Run: `cargo test -p evocrawl --features secretscan --test secretscan_providers` — expect `firm_requires_validator`: a token matching a provider signature whose checksum/structure fails is **not** Firm, and a valid one is. **Fails today: `providers.rs` does not exist and slice 1 matches one hardcoded pattern with no validator.** | `cargo`; slice 1 merged | none | Adversarial — the whole value of Firm is that it means something; the attack is to find a shape that reaches Firm without its validator passing |
| 3 | Credentials served in JSON and configuration bodies are found, and an oversized body is still rejected before it allocates | 1 | `src/crawl.rs`, `tests/secretscan_capture.rs` | Run: `cargo test -p evocrawl --features secretscan --test secretscan_capture` — a fixture serves a credential in an `application/json` body; expect it found. Then `oversized_body_still_rejected_when_widened`: a JSON body over `MAX_BODY_BYTES` is rejected before allocation. **Fails today: `crawl.rs:1707` gates on `status.is_success() && (is_html \|\| is_js)`, so a JSON body never reaches the scan at all.** | `cargo`; slice 1 merged | none | Security — S3, the widened capture is the one change in this feature that can hurt the crawler itself |
| 4 | A scan run over a saved, body-less surface reports secret scanning **unavailable**, never a clean result | 1 | `src/detect/mod.rs`, `tests/secretscan_unavailable.rs` | Run: `cargo test -p evocrawl --features secretscan --test secretscan_unavailable` — expect `reloaded_surface_scan_reports_unavailable`: a surface deserialized without secret findings reports Unavailable, and the assertion distinguishes that from an empty-and-clean result. **Fails today: nothing reports availability either way, so "no findings" is currently indistinguishable from "never looked".** | `cargo`; slice 1 merged | none | Security — S4; this is the honesty guarantee, and a wrong verdict here is how a team concludes a site is clean |
| 5 | Credentials in JavaScript string literals are found through the existing Tier-2 syntax walk, and rank above a match found in a minified byte run | 1, 2 | `src/secretscan/mod.rs`, `tests/secretscan_ast.rs` | Run: `cargo test -p evocrawl --features secretscan --test secretscan_ast` — a fixture serves a bundle with one credential in a string literal and one in a minified blob; expect both found and the literal ranked higher. **Fails today: slice 1 scans raw bytes only and has no syntax awareness, so both rank identically.** | `cargo` (oxc is already compiled — the jstier2 feature is on by default, so no new flag); slices 1-2 merged | none | none |
| 6 | The same credential seen in a bundle and in an API body is one finding with two locations, each labelled with where it came from | 1, 3, 5 | `src/secretscan/mod.rs`, `src/detect/mod.rs`, `tests/secretscan_sourcekind.rs` | Run: `cargo test -p evocrawl --features secretscan --test secretscan_sourcekind` — a fixture serves the same credential from a bundle and a JSON endpoint; expect ONE finding carrying both locations with distinct source kinds. **Fails today: each body is scanned independently and would emit two unrelated findings.** | `cargo`; slices 1, 3 and 5 merged | none | Code review — dedup that merges across sources can also merge things that are not the same; the review must confirm two different credentials never collapse into one |
| 7 | Unknown, hand-rolled secrets are caught by entropy, and are never reported Firm | 1, 2 | `src/secretscan/entropy.rs`, `src/secretscan/mod.rs`, `tests/secretscan_entropy.rs` | Run: `cargo test -p evocrawl --features secretscan --test secretscan_entropy` — expect a high-entropy value matching no provider to be found, and `entropy_is_never_firm` to hold for every entropy-sourced finding. **Fails today: `entropy.rs` does not exist and only known providers match.** | `cargo`; slices 1–2 merged | none | Adversarial — this is the noisiest class and every one of its findings now carries a full value, so the attack is to make it fire on something that is plainly not a secret |

## Notes

**Slice 1 is a fat tracer bullet on purpose.** It carries the feature flag, the value type, the
surface field, the conversion, and the SARIF path — because the first slice that emits a credential
is the first slice that can leak one. The two leak controls ship with the value, not after it.

**Slice 7 is last deliberately.** Entropy was the fourth least-confident decision at Gate 3: highest
noise, lowest confidence, and every finding now carries a full credential. Putting it last means the
provider oracle proves itself against a clean report first, and if the noise is unacceptable the
slice can be dropped without touching anything above it.

**No new dependencies.** Measured 2026-09-07: `regex = "1.11"` and `serde_json = "1.0"` are default
dependencies and `jstier2` (oxc) is in `default`, so the provider oracle, JSON walk and syntax walk
all use crates already in the graph. The banned-dependency and isolation gates should stay green
throughout; if either fires, something unintended entered the graph and the slice stops.

**SECRET-09 (hardcoded internal endpoints) is NOT in these slices.** It is a recon finding, not a
secret, and Gate 1's announcement promises nothing about it. Adding it would exceed the approved
product scope, so it needs a Gate 1 amendment first rather than quietly riding along here.

**Amendment (2026-09-07), found by reading the files before writing any code.** Slice 1's file list
was incomplete in a way that would have failed the build.

Two of the files this feature must touch — `src/lib.rs` (the module declaration) and
`src/detect/mod.rs` (the conversion) — are on the v18 guard's frozen list in
`tests/v18_cfg_coverage.rs:64`, alongside `src/protocol/mod.rs`, `src/cli.rs`, `src/main.rs` and
`src/detect/sarif.rs`. That guard asserts no line reaching the default binary has changed since a
pinned baseline, so any addition to those files trips it.

The escape is already established twice in that same file: `NON_DEFAULT_CFGS` at
`tests/v18_cfg_coverage.rs:323` lists the cfg forms that are stripped before comparison, and it was
extended for `discover` in v19 (P107) and for `dom-xss`/`sidecar` in v20 (P118) — the latter with a
comment recording that a default-inert addition to `src/detect/sarif.rs` would otherwise "falsely
trip the HEAD comparison". Adding `#[cfg(feature="secretscan")]` to that list is the same move, and
it is what makes the byte-unchanged-default claim provable rather than asserted.

So slice 1 gains `src/lib.rs` and `tests/v18_cfg_coverage.rs`, and its witness now names the guard
explicitly: the source-diff test must PASS, which is a sharper check than "the suite is unchanged".

Checked and NOT a constraint: the cfg form is matched after all whitespace is removed
(`tests/v18_cfg_coverage.rs:355`), so `#[cfg(feature = "secretscan")]` and
`#[cfg(feature="secretscan")]` are equivalent. Recorded so nobody inherits a spacing rule that does
not exist.

**red-team: not invoked — not installed in this environment.** The two slices carrying real
uncertainty (2 and 7) instead carry explicit adversarial review triggers, and slice 1's security
trigger covers the leak channels.

**Delegation: not used.** `subagent-orchestrator` is available, but the operator has directed that no
subagents be spawned in this session. Repository reading was done in this context; every file each
row names above was read on 2026-09-07 before this gate was presented, which is the process
correction carried over from the previous feature.
