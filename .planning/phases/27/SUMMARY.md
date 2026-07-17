# Phase 27 — SUMMARY (Principal & relation model)

**Status:** Complete · **Verdict:** PASS · **Requirements:** PRINCIPAL-01, PRINCIPAL-02

## What shipped

Data-only relation attributes on the harness `Identity` plus a derived, explicit `RelationClass` —
the substrate P29 (actor-overlay) and P30 (widened matrix) key on — with **zero** send-path change.

- **Types** (`src/detect/relation.rs`, new): `RoleClass(String)`, `TenantId(String)`,
  `enum Lifecycle { Active (default), Revoked }`, `struct RelationAttrs { role, tenant, lifecycle }`,
  and `enum RelationClass` encoding the 8 §13.3 rows verbatim and in order
  (`Owner, PeerSameTenant, CrossTenant, LowerRole, Anonymous, Privileged, Delegated, Revoked`).
- **Identity field**: `Identity.relation: Option<RelationAttrs>`, defaulted `None` in all 4
  constructors (the byte-identical-v4 anchor), with `with_relation(..)` builder + `relation()`
  accessor that touch only the new field — the reqwest client, cookie jar, and auth context are
  untouched.
- **Derivation**: pure, RNG-free `RelationClass::derive(subject, owner)`. Precedence
  `Revoked > CrossTenant > LowerRole > PeerSameTenant`. Owner/Anonymous are positional (never
  derived); `Privileged`/`Delegated` are never auto-derived in v5. Conservative by construction:
  no CrossTenant unless both tenants are known and differ (D-07); no LowerRole except the explicit
  `role == "low"` (case-insensitive) trial tag — never a role hierarchy (§13.3/F5).
- **CLI + wiring**: owner `--role`/`--tenant`/`--lifecycle`, second-identity `--idor-role`/
  `--idor-tenant`/`--idor-lifecycle`, third `--idor-userc-role`/`--idor-userc-tenant`/
  `--idor-userc-lifecycle` on `scan`, mirroring the existing owner/`--idor-*`/`--idor-userc-*`
  credential families. `build_relation_attrs` parses lifecycle (`active`/`revoked`, case-insensitive,
  errors otherwise) and returns `None` for an all-default bundle (so absent flags ⇒ `relation: None`).
  Threaded through `build_scan_identity`.
- **Classification attach**: `IdentityRelation { label, class }` + the pure accessor
  `IdorDetector::classify_identities(&self, owner)` — owner→Owner, each `others`+`user_c` derived
  against the owner's attrs, anonymous→Anonymous, in stable order. Side-effect free; not surfaced in
  findings/output (that is P31, DX-01).

## Files touched

- `src/detect/relation.rs` — **new** (types + `derive` + in-module golden/determinism tests).
- `src/detect/mod.rs` — `pub mod relation;`.
- `src/detect/harness.rs` — `Identity.relation` field + defaults in 4 constructors +
  `with_relation`/`relation()`.
- `src/detect/idor.rs` — `IdentityRelation` + `classify_identities`.
- `src/cli.rs` — 9 new `scan` flags (3 per identity × owner/other/userC).
- `src/main.rs` — `build_relation_attrs`; `relation` param + attach in `build_scan_identity`;
  destructure + thread the new flags.
- `tests/relation_model.rs` — **new** (byte-identical + classification integration tests).
- `tests/idor_cli.rs` — 2 new end-to-end CLI tests (flags accepted/finding unchanged; invalid
  lifecycle rejected).
- `.planning/phases/27/{PLAN,SUMMARY,VERIFICATION}.md`.

## How each requirement / success criterion is met

- **PRINCIPAL-01** — MET. `RelationAttrs { role, tenant, lifecycle }` (all optional) attach to
  `Identity` via CLI; attaching them changes no send behavior — proven by the byte-identical test
  (identical wire request + identical `ReproducibleRequest` + same gate outcome for same-credential
  identities with vs without attrs) and the unchanged-finding CLI test. `RT:MINOR-4` satisfied.
- **PRINCIPAL-02** — MET. `RelationClass` encodes exactly the 8 §13.3 rows verbatim (golden test
  asserts count + names + order) and is derived per configured identity and attached to the four the
  `IdorDetector` holds (classification test).
- **SC1** — MET. `--role/--tenant/--lifecycle` (+ `--idor-*`/`--idor-userc-*` variants) declare
  attrs; `RelationClass` is derived (owner/peer/cross-tenant/lower-role/anonymous/revoked all
  covered by the golden table + classify tests).
- **SC2** — MET. Attribute-free identity behaves byte-identically to v4 (byte-identical + unchanged
  CLI-finding tests).
- **SC3** — MET. 8 rows verbatim; attached to owner/others/userC/anonymous via
  `classify_identities`.

## Invariants

- **No new crate** — `cargo tree -p evocrawl -e no-dev` byte-identical vs HEAD; banned-dep-class gate
  PASS.
- **Send-monopoly** — no change to `replay_as`/`replay_as_metered`, the 5-gate chain,
  `OriginScopedJar`, or `EnumBudget`; all send-monopoly source-scan tests green.
- **Byte-identical** — `relation: None` == v4; attrs affect only post-response classification.
- **Determinism** — `derive` is pure/RNG-free; determinism golden asserts stable output.

## Honest caveats

- **Config-seam honesty (D-03).** ROADMAP criterion 1 says attrs are declarable "via CLI/config".
  In this codebase the `scan` subcommand builds every identity (owner + IDOR) from **direct CLI
  flags**, not from the `Config`/`ConfigOverrides` mechanism — that mechanism only feeds the `crawl`
  command (`crawl_overrides`). No scan-identity credential (v4's `--auth-bearer`, `--idor-*`, …) has
  ever flowed through the config file; they are all CLI-only. The new relation flags therefore follow
  the **exact** existing scan-identity seam (CLI). Rather than fabricate a config path that does not
  exist for any peer field, the attrs are exposed on the CLI (the honest "config" reading being that
  scan identities are configured at invocation). Adding a genuine config-file identity registry is a
  larger surface deferred to P30 if an identity count earns it (D-04) — noting it here rather than
  faking it, per the phase directive.
- **Owner relation flags added** beyond the literal `--idor-*`/`--idor-userc-*` list: D-06 requires
  the owner to carry `RelationAttrs` as the tenant **reference frame**, so `--role/--tenant/
  --lifecycle` (bare, matching owner `--auth-*`) are required for CrossTenant to be reachable at all.
  Without an owner tenant, D-07 correctly refuses to fabricate CrossTenant (→ PeerSameTenant).
- **Not surfaced in output** — `RelationClass` is computed and attached but not yet emitted in
  JSON/NDJSON/SARIF (DX-01, P31), and no serde/persist wiring was added (DX-03, P29).
- **clippy** — the repo baseline already fails strict `-D warnings` (pre-existing findings in
  `cli.rs`, `config.rs`, `sarif.rs`); this phase adds none (relation.rs is clippy-clean).
