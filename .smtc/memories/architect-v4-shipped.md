---
slug: architect-v4-shipped
created_at: 2026-07-16T15:36:07Z
modified_at: 2026-07-16T15:36:07Z
---
v4.0 Durability & Deep Detection SHIPPED 2026-07-16 (HEAD bb0d440). 6/6 phases (21 BOLA / 22 multipart / 23 redb persist / 24 DOM taint / 25 safety gates / 26 output+CI+close). 22/22 reqs. Tests: 276 default / 283 persist / 4 sidecar-unit green, 0 fail. Banned-dep-class gate PASS + firing negative control; send-monopoly source-scan + firing bypass; independent security review PASSED (2 Info both CLOSED with tests: persist file-clobber guard + sidecar file:-scheme deny). MILESTONE-AUDIT PASS (HIGH code+tests grounding). debt=0. OPEN ITEM for co-driver: static-musl-link + ldd + reproducible-release legs (BUILD-07/08 hardware half) deferred to CI — x86_64-linux-musl-gcc absent locally, no sudo; banned-dep-CLASS verified via cargo tree. Ratify the ldd/repro CI run before tagging a release. SMTC LSP cold entire milestone (cargo authoritative).