# Phase 27: Principal & relation model - Discussion Log

> **Audit trail only.** Do not use as input to planning, research, or execution agents.
> Decisions are captured in CONTEXT.md - this log preserves the alternatives considered.

**Date:** 2026-07-17
**Phase:** 27-principal-relation-model
**Areas discussed:** Derivation policy, Declaration surface, Attribute typing, Owner-reference model

---

## Derivation policy

| Option | Description | Selected |
| --- | --- | --- |
| Hybrid (structural tenant/lifecycle, tagged role) | tenant vs owner → Peer/CrossTenant; lifecycle=Revoked → Revoked; role→LowerRole only on explicit low tag; Owner/Anon structural; Privileged/Delegated never auto-derived. Honors §13.3 no-hierarchy (AUTHZ open-Q#4). | ✓ |
| Fully structural relative to owner | Any role differing from owner → LowerRole. Assumes differing role is 'lower' — the hierarchy assumption §13.3/F5 warns produces FNs + fabricated policy. | |
| Fully operator-declared | Operator names each RelationClass directly; scanner infers nothing. Most explicit but heavier burden, duplicates the enum on CLI. | |

**User's choice:** Hybrid (structural tenant/lifecycle, tagged role)
**Notes:** The load-bearing correctness seam. AUTHZ-ORACLES open-Q#4 left role-ranking genuinely open; hybrid resolves it by refusing to compute a hierarchy (LowerRole only via explicit tag).

---

## Multi-attr precedence

| Option | Description | Selected |
| --- | --- | --- |
| Single class, fixed precedence Revoked > CrossTenant > LowerRole > Peer | Deterministic; one relation trial per identity in P30; precedence golden-tested; Anonymous/Owner positional. | ✓ |
| Reject ambiguous combinations | Error at config time if >1 relation-bearing attr set. Zero ambiguity, stricter, needs a clear error. | |
| You decide | Take research default, document in CONTEXT. | |

**User's choice:** Single class, fixed precedence Revoked > CrossTenant > LowerRole > Peer
**Notes:** A revoked cross-tenant identity classifies as Revoked. Owner/Anonymous sit outside the precedence (positional).

---

## Declaration surface

| Option | Description | Selected |
| --- | --- | --- |
| Flat --idor-* / --idor-userc-* flags + config passthrough; plumbing only on the existing 4 | v4-consistent, minimal, foundation-appropriate; no new identity slots (P30). | ✓ |
| Config-file identity registry now | [[identity]] table scaling to N identities up front. Front-loads P30 but larger surface in a low-risk phase. | |
| Flat flags only (no config) | Simplest, but ROADMAP criterion 1 says 'via CLI/config'. | |

**User's choice:** Flat --idor-* / --idor-userc-* flags + config passthrough; plumbing only on the existing 4 identities
**Notes:** Phase 27 wires attrs onto owner/others/userC/anon only; the P30 trial identity slots (tenant-B/C, lower-role, revoked) stay deferred.

---

## Attribute typing

| Option | Description | Selected |
| --- | --- | --- |
| Newtypes + Lifecycle enum | RoleClass(String), TenantId(String), enum Lifecycle{Active,Revoked}. Revoked = enum match, not string compare. | ✓ |
| Bare Option<String> for all three | Simplest; lifecycle compared as string; risks typos silently mis-deriving Revoked. | |

**User's choice:** Newtypes + Lifecycle enum

---

## Attribute shape

| Option | Description | Selected |
| --- | --- | --- |
| relation: Option<RelationAttrs>, None == v4 | One field on Identity; None == byte-identical v4 (clean unchanged-v4 test anchor); inside, role/tenant Option, lifecycle defaults Active. | ✓ |
| Always-present RelationAttrs with all-empty defaults | No Option wrapper; 'behaves as v4' rests on default-equivalence not absence. | |

**User's choice:** relation: Option<RelationAttrs>, None == v4

---

## Owner-reference model

| Option | Description | Selected |
| --- | --- | --- |
| Structural Owner/Anon + owner-attrs as reference | Owner = harness.owner() always; Anonymous = anon identity always; others classified relative to the owner's RelationAttrs. | ✓ |
| Attr-only derivation for all | Even owner/anon from attrs; uniform but 'Owner' is a differential role, not an attribute. | |

**User's choice:** Structural Owner/Anon + owner-attrs as reference

---

## Owner-has-no-tenant honesty

| Option | Description | Selected |
| --- | --- | --- |
| Don't fabricate CrossTenant; classify as Peer with a coverage note | Honest: without the owner's tenant you can't assert 'cross'; P30 oracle carries 'owner tenant unknown' coverage. | ✓ |
| Assume owner is tenant-A; classify trial as CrossTenant | Simpler but asserts a boundary from an absence — FP risk P30 (dominant-FP) can't afford. | |

**User's choice:** Don't fabricate CrossTenant; classify as Peer with a coverage note

---

## the architect's Discretion

Taken at the architect's discretion following the research (user confirmed "Create context"):
- RelationClass is NOT surfaced in output/report in phase 27 (that's phase 31).
- The derivation is a pure function (no I/O, no send coupling).
- No serde/persist coupling in phase 27 (the overlay's persist round-trip is phase 29).
- Exact module placement of the derivation fn is the planner/engineer's call.

## Deferred Ideas

- P30: relation oracles + widened matrix + trial identity slots.
- P31: RelationClass + per-relation coverage in JSON/NDJSON/SARIF.
- P29: ControlState/ActorStateOverlay primitive + persist round-trip.
- [[identity]] config registry — deferred until an identity count earns it.
