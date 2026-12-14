# Final strengthening verdict

**PASS for mandatory strengthening criteria and the explicitly bounded prototype scope.** Run `20261129T054652Z`. This is not an all-input compatibility or RCE-defense guarantee. Claim 4 is partially supported because the frozen policy rejects a valid held-out configuration; that failure is preserved and a reviewed evaluation-only policy is compared separately.

The original production implementation/policy, SDK, bundle and evaluation results are preserved, with initial/final file hashes checked separately. E1 contains 25 distinct benign inputs, 7 legitimate configurations and 12 actual-module boundary conditions. E2 adds repeated static revision/context and real ledger checks. E3 repeats all nine scenarios five times, including scale-in, initialization failures, scoped outage and recovery. E4 has 50 sequential and 24 concurrent independent Pod/JVM runs; E5 checks original tests and final functional equivalence. Six research papers plus official native sources are finalized. Detailed claims, scopes and failure explanations are in the accompanying reports.

| Metric | Previous evaluation | New strengthening | Interpretation |
|---|---|---|---|
| distinct_unauthorized_inputs | 1 | 25 | 20 data-model classes, four nested graphs and one String special case; repeats are separate. |
| normal_channel_configurations | 2 restoration cases / 3 original profiles | 7 | Three training configurations, four hold-outs; frozen policy passes six, reviewed evaluation variant all seven. |
| integrity_negative_case_categories | 9 | 10 | 13 total cases including three approved categories; five repeats/group. |
| lifecycle_case_categories | 5 coverage snapshots plus negative/failure tests | 9 scenarios, 5 repeats, 2 initialization subcases | 100 new B4/B5 snapshots; Running versus service-serving outcomes remain separate. |
| independent_pod_jvm_runs | 15 | 74 | 50 sequential + 24 concurrent; a fresh Pod/JVM is the unit. |
| measured_primary_restorations | 450 | 2500 | Warm-up and diagnostic work not added to primary count. |
| measured_committed_transfers | 300 | 3700 | 2500 sequential plus 1200 concurrent; warm-up/preparation commits separate. |
| measured_ledger_queries | 300 | 3700 | Actual queries paired with measured transfers; functional/security queries separate. |
| concurrency | not measured | 1,2,4,8 workers; B0/B5; 3 independent runs/level | Separate assets; finite closed-loop workload; no saturation claim. |
| functional_regression | PASS | PASS | Original tests rerun; new B0/B5 semantic matrix and final live flow. |

New-protocol B5 versus B0: restore 4.313 → 12.340 ms (+8.027 ms; +186.10%); transfer mean 248.064 → 247.374 ms; TPS 3.810 → 3.822. These are observations under the new matched protocol, not improvements over the old experiment or formal equivalence evidence.

Read `FINAL_SECURITY_EVALUATION.md`, `FINAL_PERFORMANCE_EVALUATION.md`, `FINAL_FUNCTIONAL_VALIDATION.md`, `FINAL_LIMITATIONS.md`, `CLAIM_VALIDATION_MATRIX.md` and `REPRODUCIBILITY.md`. All detailed/presentation PNG and SVG figures have provenance in `../figures/figure_sources.json`. Final hash verification is recorded in `../implementation_hashes.json` and `../implementation_manifest/final_result_hashes.json`.
