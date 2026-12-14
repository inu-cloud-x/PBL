# ChannelGuard final evaluation strengthening — 20261129T054652Z

This directory contains **new** evaluation evidence. The original production code/policy, application bundle, SDK and prior results are preserved. The original project-wide status still refers to Phase 0–6; this run's `reports/PHASE_STATUS.json` tracks Phase 7–15 separately.

Read the generated final verdict and limitations together:

- `reports/FINAL_STRENGTHENING_VERDICT.md`
- `reports/FINAL_IMPLEMENTATION_STATUS.md`
- `reports/FINAL_SECURITY_EVALUATION.md`
- `reports/FINAL_PERFORMANCE_EVALUATION.md`
- `reports/FINAL_FUNCTIONAL_VALIDATION.md`
- `reports/FINAL_RELATED_WORK.md`
- `reports/FINAL_LIMITATIONS.md`
- `reports/CLAIM_VALIDATION_MATRIX.md`
- `reports/PRESENTATION_SUMMARY.md`
- `reports/REPRODUCIBILITY.md`

Machine-readable tables: `evaluation_summary.json`, `test_case_results.csv`, `performance_summary.csv`, `performance_run_level.csv`, `lifecycle_summary.csv`, `functional_regression.json`, `claim_validation.json` and `implementation_hashes.json`.

Raw case records, run arrays, transaction IDs and ledger results are in E1–E5 subdirectories and `raw/`. `figures/figure_sources.json` connects all PNG/SVG figures with their data and plot source. `related_work/` contains the verified references, BibTeX, comparison and primary-source snapshots. `implementation_manifest/` holds the original/final hashes and frozen artifacts.

The evaluation harness loads the frozen SDK/Main/Enforcer/Integrity classes plus separate harmless data fixtures through an authorized testing exec channel. The approved service startup remains unchanged and is independently checked. This does not claim that D3 prevents trusted administrator exec.

All test Pods/Deployments are run-labeled; only owned temporary workloads are deleted. The original protected service and Fabric network remain live. A new experiment must use a separate directory via `python3 harness/new_run.py`; the full replay refuses to overwrite a frozen run. Full fresh-cluster installation is not claimed.
