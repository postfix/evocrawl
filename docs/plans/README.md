# Software Factory targets

This repository is migrating from the GSD/anvil milestone workflow to the **Software Factory**
four-gate workflow (Product → Architecture → Program Design → Vertical Slices, each with explicit
user approval before implementation code).

**What changes.** New work runs through `software-factory start <feature>`, which creates
`docs/plans/<feature-slug>/` with `00-status.md` (gate approvals + slice checklist),
`01-product.md`, `02-architecture.md`, `03-program-design.md`, and `04-slices.md`.

**What does not change.** `.planning/` is **frozen as history, not deleted** — `MILESTONES.md`,
`PROJECT.md`, `.planning/phases/<N>/{CONTEXT,PLAN,SUMMARY,VERIFICATION}.md`, the per-milestone
audits, security reviews, and research remain the authoritative record of v1.0–v20.0 and the source
of the backlog below. `.planning/STATE.md` stops being the live position marker once a Software
Factory plan exists; `docs/plans/<slug>/00-status.md` is.

Repository orientation for a fresh session lives in [`docs/codebase-overview.md`](../codebase-overview.md).

---

## Gate-worthy targets

Each of these is a real feature — multiple files, a diff nobody wants to review in one sitting — so
each runs the full four gates in its own plan directory.

| Slug | Target | Source | Notes |
|---|---|---|---|
| `secret-exposure-detection` | Passive secret / credential exposure detection (the v21.0 milestone) | `.planning/REQUIREMENTS.md` (SECRET-01..09, OUT-23, SEC-22, BUILD-39/40) | Scope + FORK-0 (passive, read-only, zero new egress) already locked. Carries an unresolved BLOCKER — see "Open findings" below. |
| `ci-invariant-gates` | Put the release invariant gates under CI | `docs/BUILD.md` "Invariant checks (run at release)" | No `.github/` exists; `isolation-gate.sh`, `banned-dep-gate.sh`, the musl static-link + `ldd` leg, and the reproducible-hash leg only run when a human runs them. |
| `grpc-native-h2-execute` | Native-h2 on the execute/mutation path | Deferred beyond v18.0 | Today's native-h2 is reflection-recon only. Also in this family: full gRPC client/bidi streaming; protobuf cleanup automation for destructive mutation; `.proto`-text import (IMPORT-04, deferred as a +4-crate cost). |
| `dom-taint-byte-precise` | Byte-precise engine-level DOM taint | Deferred since v4.0; v20.0 ceiling | v20 shipped char/substring provenance and explicitly labels byte-precise engine taint as its ceiling. |
| `greybox-lab-fitness` | Grey-box lab-mode fitness (DB-binlog / coverage signal) | Deferred since v3.0 | The longest-standing deferral. Would relax the black-box-fitness-only invariant — a Gate 2 question, not an assumption. |
| `bola-index-sourced-ids` | BOLA sibling-id sourcing from index endpoints | Deferred beyond v4.0 | Smaller than the others; replaces the pure `W(base)=base±k ∪ {1,2}` enumeration window with observed ids. |
| `non-linux-targets` | Non-Linux target support | Deferred since v3.0 | Touches the single-static-musl invariant directly. |

**Not a feature — do first.** The v19 (phases 107–111) and v20 (112–118) implementation is on disk
but **uncommitted** on branch `AE`: 29 modified tracked files (+4217/−271) plus ~40 untracked test
and fixture files and `.planning/phases/107…118/`. Every target above builds on that tree. Commit or
explicitly park it before starting a gate.

## Fast-path work — no gates

Per the Software Factory rule on when to run gates, these are trivial or single-site fixes and
should just be done, not gated:

- Pre-existing clippy `manual_contains` at `src/detect/sarif.rs:171` (carried through v19 and v20 as
  "0 NEW").
- Fixed 30s transport timeout — make it configurable (tracked from v18).
- Static-substring LOW-01 scan (tracked from v18).
- Real-Chrome test harness: clean `/tmp/chromiumoxide-runner` + `--test-threads=1` (shared-profile
  SingletonLock) — automate rather than document.
- v19 optional follow-ups: 405/Allow-header method witness (extends `retain_headers`); tune
  `w_novel_ops` to replace-not-add if double-credit steering proves too aggressive; 04b arg-name
  validation if it ever becomes server-sourced.

## Open findings that belong to a target, not a target of their own

`.planning/REQUIREMENTS-INTERROGATION-v21.md` returned **RESHAPE-NEEDED** (1 BLOCKER · 6 MAJOR ·
4 MINOR) against the v21 requirements. These are **inputs to `secret-exposure-detection`'s Gate 2
and Gate 3**, not separate features:

- **BLOCKER-1** — `#[cfg(secretscan)] AttackSurface.retained_content` marked `#[serde(skip)]` cannot
  cross the crawl→file→scan boundary (`Command::Scan` always deserializes from JSON,
  `src/main.rs:372-374`), so the family would report **zero findings, silently, on every run**. Three
  buildable resolutions are named in the interrogation; one must be locked at Gate 2.
- MAJOR-1 FNV-1a is not one-way and `fnv1a` is private (`src/detect/sarif.rs:49`) — use
  `ring::digest::SHA256`, already in the default graph.
- MAJOR-2 the JSON/config bodies to scan are never read today.
- MAJOR-3 aggregate retention memory is unbounded (self-OOM).
- MAJOR-4 the §9.3 coverage-status rule is unspecified.
- MAJOR-5 the `redact.rs` keyword extension cannot cover the entropy path.
- MAJOR-6 a hardcoded internal endpoint is not a secret and must not render as
  `kind: "secret: exposed"`.
- MINOR-1..4 anchor drift · phantom SARIF-snippet vector · three providers lumped under one
  "CRC32-base62" · `status.is_success()` retention dropping error-body secrets.

## Carried invariants

Every target inherits the seven locked invariants recorded in
[`docs/codebase-overview.md`](../codebase-overview.md) — single-static-musl default graph
(sha `a7753795…` byte-unchanged), the one gated send chokepoint, gate order before every send,
identity isolation, hard SEC-02 no-secret-in-evidence, black-box-only deterministic offline tests,
and the frozen crawl→scan two-pass seam. A target that would break one makes that an explicit
Gate 2 decision; it is never an implementation-time discovery.

---

*Register created 2026-08-29 at commit `1fea091`. Update it when a target starts (link its plan
directory), ships, or is dropped.*
