# RESUME — v8.0 autonomous run (paused mid-P51 by user for context clear)

**Paused:** 2026-07-18, user-requested context-window clear. Do NOT auto-resume — wait for the user.

## Where the run stands
Autonomous run of v8.0 (phases 46-52). **Committed + verified: P46, P47, P48, P49, P50.**
- P46 `9ef0ec2` OAST foundation (registry/drain/Collaborator/Clock/MockCollaborator; run_scan byte-identical; carve-out gate).
- P47 `5adef37` time-based blind SQLi+cmdi (`src/oast/timing.rs` pinned contract; `src/detect/blind_time.rs`).
- P48 `5919de2` interactsh client (`src/oast/interactsh.rs`, AES-256-CTR/RSA-OAEP proven by pinned round-trip) + hand-rolled listener (`src/oast/listener.rs`). Obligation `v8-design-fork-p48` resolved (live-server leg deferred, honest).
- P49 `3b1fd33` OOB blind SQLi+cmdi (`src/detect/blind_oob.rs` generic `OobDetector`).
- P50 `aeeb661` SSRF (`OobDetector::ssrf`, ByProtocol confidence at correlation).

Test baseline at P50: **default 352/0**, **oast 467/0**, **oast-interactsh,oast-listener 466/0** (+ ssrf). Clippy: only the pre-existing v7 `sarif.rs:171 manual_contains` (out of scope). All 5 feature combos build.

## P51 (OOB XXE + RFI) — WIP, UNCOMMITTED, UNVERIFIED
4 files modified (NOT committed, NOT yet compiled/tested):
- `src/detect/candidate.rs` — added `#[cfg(feature="oast")] Locus::XmlBody { base: String }` + `key()` arm (`x:xml`).
- `src/detect/harness.rs` — added `#[cfg(feature="oast")] Locus::XmlBody` arm in `build_request` (POST, `content-type: application/xml`, body=payload). (Watch: had a duplicate-line fix; re-read the arm.)
- `src/detect/inject/mod.rs` — `param_name` XmlBody arm (`"xml_body"`).
- `src/detect/blind_oob.rs` — added `candidate_source: fn(&AttackSurface)->Vec<Candidate>` field to `OobDetector`; `new()` takes it; the 3 existing ctors (sqli_oob/cmdi_oob/ssrf) pass `standard_candidates`; NEW ctors `xxe()` (`xxe-oob` CWE-611, XmlBody candidates, ByProtocol) + `rfi()` (`rfi` CWE-98, standard candidates, `is_rfi_param`, ByProtocol); `candidates()` now delegates to `self.candidate_source`; helpers `standard_candidates`/`xml_body_candidates` (pages + `f.form.action`)/`xxe_primitives`/`rfi_primitives`/`is_rfi_param`.

### REMAINING to finish P51
1. Register `OobDetector::xxe(oast_pending.clone(), oast_collaborator.clone())` + `::rfi(...)` in `src/main.rs` (the `#[cfg(feature="oast")]` family-registration block, alongside ssrf).
2. Write `tests/xxe_rfi.rs` (net-free, `#![cfg(feature="oast")]`): xxe fires (XmlBody plant → Mock hit → Firm `xxe-oob`), rfi fires (`rfi` on include param), no-interaction⇒NotObserved, no-collaborator⇒Unavailable, rfi ignores non-include param. Reuse the `tests/ssrf.rs`/`tests/blind_oob.rs` helper pattern.
3. `cargo build` (default) + `--features oast` + verify Locus::XmlBody edits are wholly cfg-gated (default byte-unchanged).
4. Run: `cargo test` (default, expect 352/0 unchanged), `cargo test --features oast` (xxe/rfi green), `cargo test --test oast_cfg_coverage`, clippy `--features oast --lib`, send-monopoly gates.
5. Write `.planning/phases/51/{CONTEXT,PLAN,SUMMARY,VERIFICATION}.md` (CONTEXT not yet written for P51 — write it). Commit `feat(51): OOB XXE + RFI`.

### Then P52 (final phase — close)
Honest output across JSON/NDJSON/SARIF (new kinds already auto-derive: sqli-blind-time/cmdi-blind-time/sqli-blind-oob/cmdi-blind-oob/ssrf/xxe-oob/rfi); re-assert carve-out + local byte-unchanged + banned-dep matrix + net-free determinism suite; scope/consent/RoE docs (archaeologist); security review + MILESTONE-AUDIT. Requirements OUT-11, SEC-09, BUILD-16. Then milestone close (`anvil-complete-milestone`): update MILESTONES.md, docs/ refresh, STATE.

## Resume protocol
Re-read this file + `.planning/STATE.md` + `.planning/ROADMAP.md` (phases 51-52 detail). Decide whether the uncommitted P51 WIP is coherent (build `--features oast`); if broken, finish it per REMAINING above. Do NOT commit until P51 compiles + tests green.
