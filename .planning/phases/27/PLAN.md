# Phase 27 — PLAN (Principal & relation model: PRINCIPAL-01 + PRINCIPAL-02)

> Data-only additions to the harness `Identity` + a derived `RelationClass`. **No** send-path change
> (`replay_as`/`replay_as_metered`, the 5-gate chain, `OriginScopedJar`, `EnumBudget` untouched).
> Executes the LOCKED CONTEXT decisions (D-01..D-07, MH-01..MH-04); no forks re-opened.

## Task 1 — Types (PRINCIPAL-02 / MH-02 / D-05)
New sibling module `src/detect/relation.rs` (DX-04 placement call):
- Newtypes `RoleClass(String)`, `TenantId(String)`; `enum Lifecycle { Active(default), Revoked }`.
- `struct RelationAttrs { role: Option<RoleClass>, tenant: Option<TenantId>, lifecycle: Lifecycle }`
  (`Default` ⇒ all-absent/Active == attribute-free).
- `enum RelationClass` — the 8 §13.3 rows **verbatim, in order**:
  `Owner, PeerSameTenant, CrossTenant, LowerRole, Anonymous, Privileged, Delegated, Revoked`.
- Derives: `Debug, Clone, PartialEq, Eq` (+ `Copy` on the field-less enums). **No serde/persist
  wiring** this phase (DX-03).

## Task 2 — Identity field (MH-01 anchor / D-05)
`src/detect/harness.rs`: add `relation: Option<RelationAttrs>` to `Identity`; default `None` in all
**4** `Ok(Self{…})` constructors (`anonymous`/`authenticated`/`authenticated_with_jar`/
`from_crawl_session`). Add builder `with_relation(self, RelationAttrs) -> Self` (touches only the
field) + accessor `relation(&self) -> Option<&RelationAttrs>`. `None` == byte-identical v4.

## Task 3 — Derivation (MH-04 / D-01 / D-02 / D-06 / D-07 / the conservative lens)
Pure, RNG-free `RelationClass::derive(subject: &RelationAttrs, owner: &RelationAttrs) -> RelationClass`:
- Owner/Anonymous are **positional** (assigned by the caller), never produced here.
- Precedence `Revoked > CrossTenant > LowerRole > PeerSameTenant`.
- Cross-tenant only when **both** tenants known **and** differ (**D-07 no-fabrication**: owner tenant
  absent ⇒ never CrossTenant ⇒ Peer).
- LowerRole only from the explicit `role == "low"` (case-insensitive) trial tag; a bare role
  difference ⇒ Peer (§13.3/F5: no role ranking). `Privileged`/`Delegated` never auto-derived.

## Task 4 — CLI + wiring (SC1 / D-03)
`src/cli.rs` `Scan`: add owner `--role`/`--tenant`/`--lifecycle`, second-identity
`--idor-role`/`--idor-tenant`/`--idor-lifecycle`, third `--idor-userc-role`/`--idor-userc-tenant`/
`--idor-userc-lifecycle` (mirroring the existing owner/`--idor-*`/`--idor-userc-*` families). Owner
flags exist because D-06 needs the owner's tenant as the reference frame for CrossTenant.
`src/main.rs`: `build_relation_attrs(role, tenant, lifecycle) -> Result<Option<RelationAttrs>>`
(lifecycle parses `active`/`revoked` case-insensitively, errors otherwise; all-default ⇒ `None`);
thread a `relation` param through `build_scan_identity` and attach on owner/other/userC.

## Task 5 — Attach classification (SC3 / D-06)
`src/detect/idor.rs`: `IdentityRelation { label, class }` + pure accessor
`IdorDetector::classify_identities(&self, owner: &Identity) -> Vec<IdentityRelation>`
(owner→Owner, each `others`+`user_c` via `derive` vs the owner's attrs, anonymous→Anonymous; stable
order). Side-effect free — no send/gate/budget interaction. NOT surfaced in findings/output (DX-01,
phase 31).

## Tests
- `src/detect/relation.rs` `#[cfg(test)]`: 8-rows-verbatim golden; table-driven `derive` (every
  derivable class + both precedence cases + no-fabricated-CrossTenant + role≠"low"⇒Peer);
  determinism; lifecycle default.
- `tests/relation_model.rs`: **byte-identical** (same-cred identity with vs without `RelationAttrs`
  → identical recorded wire request + identical `ReproducibleRequest` + same gate outcome);
  `classify_identities` over the 4 identities (Owner/CrossTenant/Revoked/Anonymous; Peer/LowerRole;
  D-07 no-fabrication).
- `tests/idor_cli.rs`: relation flags accepted end-to-end with the finding **unchanged**; invalid
  `--idor-lifecycle` rejected (non-zero exit).

## Verification (must_haves)
- `cargo build -p evocrawl` clean; `cargo test` (≥276) + `cargo test --features persist` (≥283) green.
- `cargo clippy` — no NEW findings (repo baseline already carries pre-existing findings).
- `cargo tree -p evocrawl -e no-dev` byte-identical vs HEAD; `scripts/banned-dep-gate.sh` PASS
  (musl-link/ldd leg CI-only, toolchain absent).
- Send-monopoly source-scan tests green.
