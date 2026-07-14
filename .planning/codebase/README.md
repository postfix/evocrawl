---
author: architect
responsible: architect
kind: codebase-map-index
status: current
---

# EvoCrawl Codebase Map

Compounding map of the inherited EvoCrawl system, produced during the assess-and-document
milestone. Grounded in SMTC (structural layer on JS/Python) + full-read subsystem passes;
every claim confidence-tagged (HIGH / MEDIUM / LOW).

## Read order
1. **ARCHITECTURE.md** — cross-subsystem architecture, the 4-stage run lifecycle, the
   evolutionary core, and the file/Kafka/config contracts that are the real integration API.
2. **STACK.md** — toolchain + dependency inventory and the reproducibility verdict.
3. **LANDMINES.md** — prioritized landmines & undocumented invariants (the highest-value output).
4. **subsystems/** — the six source-grounded deep maps this synthesis is built from:
   - `01-crawl-core.md` — the crawler/GA/attack engine (`crawl/`)
   - `02-replay-analysis.md` — IDOR replay + analysis (`replay/`)
   - `03-utils-login.md` — shared library + per-app login/config (`utils-evo/`)
   - `04-inputs-detection.md` — MySQL-binlog DB-insertion feedback (`inputs_detection/`)
   - `05-orchestration.md` — operator control plane + README (top-level)
   - `06-experiments.md` — target-app Docker harnesses + coverage (`experiments/`)

## Maintenance
Refresh at each milestone close so the map matches HEAD (archaeologist's standing duty).
