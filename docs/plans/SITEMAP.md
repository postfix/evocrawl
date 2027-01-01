# Plans

| Feature | Date | Author | Modules | Status | Summary |
|---|---|---|---|---|---|
| [secret-exposure-detection-v3](secret-exposure-detection-v3/) | 2026-12-29 | Janis Vizulis | src/secretscan, src/crawl.rs, src/persist.rs, src/report.rs, src/detect, src/jsanalyze.rs, src/extract.rs | Complete, approved 2026-12-29 | Opt-in detection of credentials that a scanned website exposes. Open findings: [open-items.md](secret-exposure-detection-v3/_work/open-items.md) |
| [api-learning](api-learning/plan.md) | 2026-12-31 | Janis Vizulis | src/evo, src/jsanalyze.rs, src/crawl.rs, src/report.rs, src/detect | Phase 1 of 6 built | `crawl` and `scan` learn how an ordinary REST API is built: fields, links, confirmed calls, steering |
