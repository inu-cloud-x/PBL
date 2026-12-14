# ChannelGuard project status

**Overall verdict: PASS for the explicitly scoped experimental prototype.** Updated 2026-11-29T05:26:17.066586+00:00.

| Phase | Status | Acceptance criteria | Verified results | Remaining issues |
|---|---|---|---|---|
| 0 | PASS | Resource and primary-source feasibility | Existing state recorded; official advisory/CNA record; SDK tag, Maven sources and bytecode match; local tool versions fixed | NVD/ACM browser access limited; alternative primary sources preserved |
| 1 | PASS | Actual K8s Fabric, SDK, two channels, real transactions and persistent client restoration | TLS peers/orderer, CA and real contract; two independent ledger seeds; create/query/update/transfer; replacement client restores PV artifacts | Cryptogen enrollment; peer/orderer storage is ephemeral |
| 2 | PASS | M1–M4 benign source/runtime validation | Baseline readObject then ClassCastException; damaged header exception; real restored transactions in Kubernetes | No RCE test, by design |
| 3 | PASS | Actual SDK filtering, normal restoration, graph bounds and transactions | 25 approved classes; 187 calls per normal A/B; native fixture rejection and separate depth/reference/array/input bounds; transactions retained | Explicit manual review; only tested SDK/configuration scope |
| 4 | PASS | Signed bytes, context, revision, post-restoration identity and transactions | Approved A succeeds; all 9 negative cases reject under B3/B4; D1 alone restores B and its actual ledger | Static approval and test keys; no distributed signing/rotation |
| 5 | PASS | Live mutation/validation, lifecycle, fail-closed and startup gating | B5 runtime coverage 100% across five snapshots; omission repaired; six intentional negative admission tests reject; D1/D2 initialization failures never serve | Exact namespace, trusted administrators, local bundle/PV adaptation |
| 6 | PASS | E1–E4 actual measurements and reproducible artifacts | 15 benchmark runs, 300 measured committed transfers and 300 interleaved queries; 450 measured restorations; admission timings; 7 PNG/SVG figures; final regression PASS | Small sequential shared-cluster experiment; no saturation/generalization claim |

Evidence index: [implementation](results/final_implementation_report.md), [evaluation](results/final_evaluation_report.md), [machine-readable summary](results/evaluation_summary.json), [raw regression](evaluation/raw/end-to-end-regression.json), [figures](evaluation/figures), [reproduction](README.md).
