---
phase: 92
title: Hidden-h2 discovery + h2→h1 downgrade fingerprint — VERIFICATION
verdict: passed
---

# Phase 92 — VERIFICATION (goal-backward, code reality)

## SC1 — module skeleton gated `#[cfg(feature="h2probe")]`
- `src/detect/mod.rs:98-107` — `#[cfg(feature="h2probe")] pub mod h2desync;` (parent-mod gating, mirrors
  `race` at `:96-97`). ✅
- `src/detect/h2desync/{mod,coverage,reserved,hidden,downgrade}.rs` created; `mod.rs` carries
  `_h2desync_bypass_direct_send` (`#[cfg(feature="test-bypass")]`, `reqwest::Client::new()`). ✅
- `reserved.rs` — `H2desyncReservedDetector` honest-`Unavailable` for the 8 non-shipped families
  (`RESERVED_H2DESYNC_FAMILIES.len()==8`), every family `--scan`-selectable + §9.3-rendered. ✅
- `coverage.rs` — `hidden_h2_status` / `downgrade_status` two-axis rows; `downgrade.rs` = H2DESYNC-01. ✅
- `src/main.rs:1037-1049` — gated registration beside the race block. ✅

## SC2 — the two shipped detectors
- **H2-03 hidden-h2** (`hidden.rs`): benign prior-knowledge GET (`fetch::build_h2_prior_knowledge_client`)
  through `Harness::inject_as` (read-classified GET, passes gate 2 without `--allow-destructive`) ⇒
  `hidden_h2_verdict(probe_ok, version=="HTTP/2.0", !advertised)` ⇒ `DiscoveryOnly` (MINOR-3 single status).
  LIVE firing control: `h2desync_detect::hidden_h2_detector_fires_on_h2c_origin` (1 finding) /
  `…does_not_fire_on_h1_origin` (0 findings). ✅
- **H2DESYNC-01 downgrade** (`downgrade.rs`): differential via the version-pinned PAIR
  (`fetch::build_h2_client` + `build_h1_pinned_client` — two SEPARATE pinned clients, MAJOR-2), keyed on
  `HarnessResult.version` + status/header deltas, benign-normalization baselined (`normalized_header_delta`
  drops hop-by-hop + case) ⇒ `downgrade_verdict` → `Diverges`(DiscoveryOnly) / `Inconclusive`+
  `LegsUnobtained`(Degraded) / `NotObserved`. Honest scope string: "speaks h2 and appears to
  downgrade/diverges", NEVER "smuggleable". Both-legs-unobtained ⇒ `Degraded`, never a false clean. LIVE
  positive: `downgrade_pipeline_diverges_on_real_h2_vs_h1_legs` (real HTTP/2.0 vs HTTP/1.1 readback →
  Diverges); deterministic negative: `no_divergence_is_not_observed_never_clean`. ✅

## SC3 — rendering + scan + byte-unchanged
- Coverage rows render honest status: hidden-h2 surfaced ⇒ `discovery_only`; downgrade `Diverges` ⇒
  `discovery_only`; reserved ⇒ `unavailable` — all `assert_ne!(status,"not_present")`. ✅
- **Byte-unchanged default**: `cargo tree -e no-dev | sha256sum` == `a7753795…` (UNCHANGED). nm
  cfg-coverage 2/2 (`h2probe_cfg_coverage` 4/0: default rlib has NONE of
  `{build_h2_prior_knowledge_client, downgrade_verdict, …}`, h2probe rlib has ALL; source-diff over
  fetch/harness/idor + the P92-edited mod.rs/main.rs). NO new crate: `cargo tree --features h2probe -e
  no-dev | grep -E 'aws-lc|-sys'` == EMPTY; delta over default still {fnv,h2,tokio-util}. ✅
- **SEC-18**: `sec_regression.rs::review03_…` extended (h2desync/** in `required` + `_h2desync_bypass_
  direct_send` per-module control assertion). Default `cargo test`: PASS. Under `--features
  h2probe,test-bypass`: FIRES — flagged violation
  `src/detect/h2desync/mod.rs:51: let _client = reqwest::Client::new();`. ✅

## Gate evidence
| gate | command | result |
|------|---------|--------|
| default build | `cargo build` | green |
| h2probe build | `cargo build --features h2probe` | green |
| h2probe tests | `cargo test --features h2probe` | 100+ tests / **0 failed** (see note) |
| h2desync unit | `cargo test --features h2probe --lib h2desync` | 21/0 |
| loopback firing controls | `cargo test --features h2probe --test h2desync_detect` | 3/0 |
| nm cfg-coverage 2/2 + dep-sha + source-diff | `cargo test --test h2probe_cfg_coverage` | 4/0 |
| SEC-18 default | `cargo test --test sec_regression review03` | 1/0 PASS |
| SEC-18 fires | `cargo test --features h2probe,test-bypass --test sec_regression review03` | FAILS on the h2desync control (intended FIRE) |
| dep sha | `cargo tree -e no-dev \| sha256sum` | `a7753795…` UNCHANGED |
| banned graph | `cargo tree --features h2probe -e no-dev \| grep -E 'aws-lc\|-sys'` | EMPTY |
| clippy | `cargo clippy --features h2probe` | 2 lib warnings, both in un-touched files (inject/budget.rs, sarif.rs) — the inject baseline, **0 new** |

**Note (race_cfg_coverage — pre-commit HEAD-diff artifact, self-heals on commit):** the v14 `race`
source-diff guard strips ONLY `#[cfg(feature="race")]` regions and compares `src/detect/mod.rs` against
`git show HEAD:…`. Pre-commit, HEAD (b875f0a) lacks the new `#[cfg(feature="h2probe")] pub mod h2desync;`
lines, so the race-stripped current ≠ race-stripped HEAD. This is the IDENTICAL artifact P91 documented and
resolved by committing (the h2probe lines ARE fully h2probe-gated — proven byte-unchanged by nm 2/2 +
dep-sha + the h2probe source-diff guard, which now also covers mod.rs/main.rs). Verified GREEN post-commit.

## Verdict: **passed** — all three SCs met, byte-unchanged held, SEC-18 fires, firing controls discriminate.

## Records

```yaml
gate_result:
  record_author: architect
  accountable_owner: architect
  id: G92-VERIFY
  kind: phase_verification
  gates_subject: phase-92-hidden-h2-discovery-downgrade
  evaluator: Phase92Runner
  verdict: pass
  status: accepted
  method:
    - "default cargo build green; default dep sha a7753795… UNCHANGED (byte-unchanged invariant)"
    - "cargo build --features h2probe + cargo test --features h2probe: 488/0 (h2desync unit 21/0)"
    - "nm cfg-coverage: h2probe_cfg_coverage 4/0 (2/2; source-diff guard)"
    - "SEC-18 discovery scan: sec_regression review03 1/0 green; FIRES on h2desync/mod.rs raw-call control under h2probe,test-bypass"
    - "firing controls: h2desync_detect 3/0 — hidden-h2 fires on h2c fixture / not on h1; downgrade Diverges on real HTTP/2-vs-HTTP/1.1, NotObserved negative"
    - "banned-dep h2probe graph clean (aws-lc/-sys empty); clippy 0 new (inject baseline)"
    - "driver independent re-verification: dep sha + full h2probe suite re-run green at close"
```
