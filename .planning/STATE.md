---
gsd_state_version: 1.0
status: planning
stopped_at: "v21.0 KICKOFF — scope LOCKED (Secret / credential exposure detection; PASSIVE/read-only, FORK 0). Research-first selected; 4-agent intake research next, then requirements → roadmap. Phases number from 119. NEXT: define requirements."
last_updated: "2026-07-25T13:00:00.000Z"
last_activity: 2026-07-25 - v21.0 milestone STARTED (co-driver scope lock: passive secret-exposure detection; research-first).
progress:
  total_phases: 0
  completed_phases: 0
  total_plans: 0
  completed_plans: 0
  percent: 0
---

# Project State

## Project Reference

See: .planning/PROJECT.md (updated 2026-07-25)

**Core value:** Reach the surface other crawlers can't — authenticated + JS-rendered — as one fast static Rust binary.
**Current focus:** v21.0 — Secret / credential exposure detection. A black-box, **passive** detection family that flags secrets the target itself exposes to the crawler (provider API keys/tokens, cloud creds, private-key blocks, hardcoded internal endpoints) by scanning **already-fetched** served responses (JS bundles via Tier-2 oxc, inline scripts, JSON/config bodies) with **no new egress**. Off-by-default `secretscan` ⇒ DEFAULT single-static-musl binary + dep-graph sha `a7753795…` byte-unchanged + nm cfg-coverage + zero new default-graph crate. Reuse v2 `Detector` trait + registry, Tier-2 oxc extraction, `src/detect/race/redact.rs`, and the hard SEC-02 no-secret-in-evidence invariant.
**Status:** v21.0 KICKOFF IN PROGRESS (2026-07-25). Scope + FORK-0 (passive/read-only) LOCKED by co-driver. Research-first selected — 4-agent intake research (Stack / Features / Architecture / Pitfalls) next. Requirements + roadmap to follow.

## Current Position

Phase: Not started (defining requirements)
Plan: -
Status: v21.0 — research-first intake, then requirements definition, then roadmap. Phases number from 119.
Milestone: v21.0 — Secret / credential exposure detection. Requirements + roadmap NOT yet authored.
Last activity: 2026-07-25 - v21.0 milestone started (scope lock + research-first).

Total Phases: v1.0=8 (1-8), v2.0=5 (9-13), v3.0=7 (14-20), v4.0=6 (21-26), v5.0=6 (27-32), v6.0=7 (33-39), v7.0=6 (40-45), v8.0=7 (46-52), v9.0=7 (53-59), v10.0=5 (60-64), v11.0=5 (65-69), v12.0=4 (70-73), v13.0=6 (74-79), v14.0=4 (80-83), v15.0=7 (84-90), v16.0=5 (91-95), v17.0=5 (96-100), v18.0=6 (101-106), v19.0=5 (107-111), v20.0=7 (112-118). v21.0 numbers from 119.
Completed Phases (all milestones): 1-118. **v1.0-v20.0 ALL SHIPPED+CLOSED.**

## Accumulated Context

### Locked invariants (carried, all milestones)

- **Single-static-musl DEFAULT** dep-graph sha `a7753795…` **byte-unchanged + nm cfg-coverage** (zero new default-graph crate; cargo-tree gate). Every new detection capability is feature-gated OFF the default graph.
- **ONE gated send chokepoint** `src/detect/harness.rs` (scope→method→destructive→budget→rate); extend never bypass; fires under `test-bypass`. **v21 is passive/read-only ⇒ it adds NO new egress and does not touch the Harness.**
- Black-box / read-safe; mutating ops stay `PolicyBlocked` without `--allow-destructive`.
- **SEC-02 (hard):** no captured secret/PII value ever reaches a finding, log, or output — evidence cites only our-side facts + a redacted fingerprint. Enforced with firing controls (`src/detect/race/redact.rs`, `Secret` redacted-Debug, per-family SEC-02 tests).
- Deterministic (seeded) net-free default tests; honest coverage vocabulary (`NotObserved` ≠ `NotPresent`; Firm = structurally validated, Tentative = heuristic/acceptance-only).

### v21 subsystem reuse points (verify against `.planning/codebase/MAP.md` + intake research)

- `src/detect/mod.rs` + the v2 `Detector` trait/registry — the plug point for the new passive secret detector(s) (registered like existing families; toggleable).
- `src/detect/race/redact.rs` — `redact_evidence` (session/token/csrf/auth/password/secret/api-key/cookie + Bearer + email families, bounded to `EVIDENCE_MAX`) + the `REDACTED` placeholder — reuse/extend for secret-finding evidence + fingerprinting.
- Tier-2 oxc static-JS analysis (`jstier2`, default; `src/…` ladder) — extract JS string literals/assignments from served bundles + inline scripts as scan candidates.
- `src/capability.rs` — the §9.3 honest capability lattice (`CapabilityStatus`, no `NotPresent`) for the new family's coverage row.
- `src/report.rs` / `src/crawl.rs` / `src/detect/sarif.rs` — finding rendering across JSON/NDJSON/SARIF 2.1.0 (add the `secret: exposed` kind + coverage row).
- Gates to extend (never bypass): `.smtc/analyzers/send-monopoly.yaml`, `scripts/banned-dep-gate.sh`, the `nm` cfg-coverage gate — the new feature must be OFF the default graph + carry a firing SEC-02 redaction control.

### Pending Todos

None blocking. v21.0 scope LOCKED (passive secret-exposure detection). Research-first selected — 4-agent intake research (Stack / Features / Architecture / Pitfalls) is the next step, then requirements definition (REQ-IDs), then in-band roadmap + independent red-team + co-driver approval. Open design/plan calls to resolve downstream: (a) `regex` vs hand-rolled matchers for provider signatures (dep-graph-unchanged constraint — verify whether `regex` is already in the default graph or if signatures stay hand-rolled); (b) entropy threshold + charset gating to keep FP honest (Tentative ceiling); (c) exact provider-signature corpus + which have checksums for a Firm structural validator.

### Blockers/Concerns

- **FP / over-claim risk:** entropy heuristics are FP-prone; the Firm(structural-validator)/Tentative(entropy) split + per-class firing negative controls are load-bearing (intake research + requirements-interrogation must stress this). "A high-entropy string appeared" is not "a secret is exposed."
- **SEC-02 self-leak risk:** the scanner itself handles raw secret material in memory — evidence/fingerprint must NEVER echo the secret (extend `race/redact.rs`; a firing redaction control is mandatory, like the v17 `sec02_injection_finding_never_carries_decoded_response_value` test).
- **Dep-graph-unchanged default:** if provider signatures need `regex`, confirm it is ALREADY in the default `-e no-dev` graph (byte-unchanged) — otherwise hand-roll matchers or gate the crate OFF default; any named gated symbols ship visible to nm cfg-coverage.
- **Anti-features must stay honest:** active provider-API validation (new egress), git-history scanning, and rotation/remediation are OUT — the affected capabilities render `NotObserved`/`Unavailable`, never faked.
- Substrate: SMTC LSP may be cold — cap cert tiers at Structural; cargo authoritative for Rust. OMP `agents_installed:false` ⇒ subagents via OMP `task` (not `anvil-cc spawn`/native teammates); machine-typed `gate_result` records partial (VERIFICATION.md verdicts + prose authoritative). Untracked `.smtc/memories/architect-*` notes from prior closes remain untracked (do not sweep). Prior-milestone ROADMAP/REQUIREMENTS + `.planning/phases/{01..118}/` remain on disk un-archived; v21 continues numbering from 119 (no collision).

## Session Continuity

Last session: 2026-07-25 (v21.0 KICKOFF — co-driver selected "Secret / credential exposure scan" from the next-milestone options; scope + FORK-0 passive/read-only LOCKED; scope + research-first confirmed. PROJECT.md updated to v21.0 Current Milestone + v20.0 moved to Validated; STATE.md reset).
Stopped at: v21.0 KICKOFF — research-first selected. NEXT: spawn 4-agent intake research → synthesize → define requirements → roadmap.

---
*Project state — v21.0 (Secret / credential exposure detection) KICKOFF. Passive/read-only secret-exposure detection scoped (FORK 0); research-first; phases number from 119. v1.0-v20.0 all SHIPPED+CLOSED.*
