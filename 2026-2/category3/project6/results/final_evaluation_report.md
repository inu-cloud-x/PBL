# Final evaluation report

**PASS within the explicit prototype scope.** All plotted results originate in preserved raw observations. 2026-11-29T05:26:17.066586+00:00

## Environment and methodology

Ubuntu 24.04 amd64; Kubernetes 1.32.2/containerd 1.7.25, existing shared two-node cluster. Real Fabric 2.5.12, CA 1.5.15, SDK 2.2.26, Java 17, Go 1.25.1. Original state, tool versions, source revisions, archive/application hashes and image digests are recorded in `environment_preflight.*`, `version_manifest.json` and `*-before.json`. Official published SDK Maven sources exactly match the inspected tag's HFClient source; its bytecode also confirms the readObject/cast path.

| Baseline | D1 | D2 | D3 | Use |
|---|---|---|---|---|
| B0 original SDK behavior | No | No | No | E1/E2/E4 |
| B1 native Kubernetes restrictions | No | No | No | E1, separate hardened Pod |
| B2 filter only | Yes | No | No | E1/E2/E4 |
| B3 integrity only | No | Yes | No | E2/E4 |
| B4 manual protection | Yes | Yes | No | E2/E3/E4 |
| B5 full ChannelGuard | Yes | Yes | Yes | E3/E4 |

B0/B1 E1 use separate Pods: B1 adds RuntimeDefault seccomp, dropped capabilities and a read-only root filesystem; the same test UID/resources and SDK are retained. E4 deliberately holds these native restrictions, image/bundle, node, identity, input, resource limits (1 CPU/512 MiB), network, chaincode and workload constant across runtime configurations. The uniform restoration harness includes file/size/policy loading, even in B0; it measures the application's complete restoration path, not an isolated readObject instruction. D1/D2 differences are enabled explicitly. B0/B2/B3/B4 measurement order is shuffled per repeat; B5 follows admission activation, so residual time/order/system-load effects remain possible.

Three fresh Pods/JVMs per configuration; each run has 5 warm-up and 30 measured restorations, separate 5+30 manifest/signature checks, one unmeasured asset creation, three warm-up queries, then 20 measured valid-commit transfers with 20 interleaved ledger queries. Total: 15 runs, 300 measured committed transfers, 300 measured queries and 450 measured restorations. Raw arrays retain outliers. Means, medians, sample SD and linearly interpolated percentiles are preserved. Percentiles pool the 60 transfers/configuration. TPS counts committed transfers over the sequential transfer-plus-query wall interval and is not peak Fabric capacity.

## E1: Deserialization policy

B0/B1 each encounter the benign fixture and then raise ClassCastException after readObject; neither has a rejecting filter. Their unauthorized-filter rejection rate is 0/1. A separate observation-only trace identifies the class and is not treated as a protected baseline. B2 rejects the same fixture with InvalidClassException and a native REJECTED decision (1/1), before that final cast. All three restore both normal channels (2/2; observed false rejection 0/2). B2 records 187 callbacks per A/B artifact. This is one explicit unauthorized fixture plus separate graph-bound tests, not a statistically broad RCE detection rate.

Bounds reject at depth 9 with limit 8; reference 21 with limit 20; byte-array length 4096 with limit 128; complete oversize input before SDK entry. Normal two-peer artifacts are 6271 bytes; an initialized single-peer profile is 5009 bytes/141 callbacks. All share the 25 explicitly reviewed classes. Filter-only and combined protection preserve real create/query/update/transfer behavior.

## E2: Channel state approval

B0/B2 restore 9/9 negative test inputs; B3/B4 restore 0/9. Approved A succeeds 1/1 in all four groups. A normal signed B artifact and a retained-type A→B name modification both reach B's real independent ledger under B0/B2. D2 rejects wrong context or altered hash before SDK deserialization. Other negative cases cover invalid signature, signed wrong revision/application/namespace, correctly signed bytes whose actual restored name disagrees, noncanonical representation and extra metadata fields. The post-name mismatch intentionally reaches SDK under D2 before the final identity check. No RCE claim is made.

## E3: Deployment coverage

Correct B4 templates preserve runtime coverage during initial deployment, recreation, scale-out and rolling update. A deliberately changed startup command on a new manually deployed Pod creates one unprotected service among two running targets: coverage 50%. This is a configuration omission scenario, not a claim that scaling itself drops settings.

B5 coverage is 100% for initial, recreation, scale-out, rolling update and omitted-config automatic repair snapshots. Scale-out/rolling/repair snapshots each show 2/2 protected running Pods, zero unprotected serving Pods. Both manually correct and automatically protected lifecycle operations retain successful ledger transactions. Failed admission objects are excluded from coverage and counted separately; an empty running set would yield null coverage.

The real API rejects 6/6 deliberate negative requests: image, JVM override, host networking, sidecar, direct image UPDATE and unavailable webhook. A valid omitted-config request is accepted/repaired and serves real protected transactions. Thirty additional measured valid dry-runs all succeed. The outside namespace remains allowed during controller outage. Invalid D1 policy and D2 key tests both fail before socket creation; their logs and Pod statuses are saved. Thus protection coverage is accompanied by normal deployment success evidence, rather than achieved by refusing all Pods.

## E4: Actual performance

Restoration is mean ± sample SD over 90/config; Pod Ready is mean of 3 fresh Pods from Kubernetes creation/Ready timestamps; transaction percentiles pool 60/config; TPS is mean ± SD of 3 runs. CPU is JVM process CPU time divided by transaction-workload wall time. Memory is the cgroup end-of-workload snapshot, **not peak memory**. Heap snapshots are also retained. CPU/heap figures describe the transaction interval, not total cluster resource use.

| Config | Restore ms mean ± SD | Pod Ready s | Tx p50 / p95 / p99 ms | TPS mean ± SD | CPU cores | Container MiB |
|---|---|---|---|---|---|---|
| B0 | 5.532 ± 9.164 | 12.667 | 243.30 / 307.12 / 314.09 | 3.704 ± 0.069 | 0.504 | 173.0 |
| B2 | 7.943 ± 16.112 | 12.333 | 245.14 / 300.64 / 311.60 | 3.705 ± 0.080 | 0.494 | 173.3 |
| B3 | 18.060 ± 22.949 | 12.333 | 245.76 / 309.33 / 315.95 | 3.682 ± 0.109 | 0.483 | 174.5 |
| B4 | 18.232 ± 21.743 | 12.667 | 245.18 / 290.49 / 308.69 | 3.683 ± 0.126 | 0.495 | 172.9 |
| B5 | 17.186 ± 21.973 | 12.667 | 244.53 / 311.32 / 314.95 | 3.692 ± 0.021 | 0.496 | 172.6 |

B5 versus B0 observed mean restoration change: **210.63%**; mean transfer latency change: **-0.44%**; throughput reduction: **0.30%**; Pod Ready change: **0.00%**. Negative values indicate a lower measured value, not proof of a protective speedup. Shared-cluster scheduling, JIT and CPU quota throttling produce visible outliers; these three-run observations are not statistical evidence of equivalence or a universal overhead bound.

B5 mean Ed25519 verify-only time: 3.498 ms; complete manifest/hash/context verification: 7.887 ms; cumulative D1 callback time per restoration: 0.709 ms. The verify-only microbenchmark is also run diagnostically in B0/B2, where D2 is not active in the restoration path. Callback time includes policy-check/audit instrumentation and is not computed by subtracting two noisy end-to-end means.

Admission API dry-run roundtrip includes kubectl/process/API overhead: baseline mean 203.125 ms, protected mean 222.653 ms (30 each, after 5 warm-ups). Controller mutate/validate handler distributions are separately in `evaluation_summary.json`; those exclude transport/TLS overhead. Application-only startup and deployment-wall durations are retained alongside Pod Ready measurements; deployment wall may include old-Pod termination grace time.

## Evidence, failures and reproduction

Raw: `evaluation/raw/e1-*.json`, `e2.json`, `coverage-*.json`, `admission-*.json`, `startup-failure-*.json`, `benchmark-B*-*.json`, `startup-*.json`, `end-to-end-regression.json`. The measured signed artifact set and verification key are backed up to `evaluation/raw/measured-artifacts/` before final artifact regeneration. Phase 1/transaction/filter/controller logs remain under `results/` and E1 baseline logs under `evaluation/E1_deserialization/baseline/`.

Figures E1–E7 are PNG and SVG under `evaluation/figures/`, produced exclusively by `scripts/generate_figures.py`; `performance_summary.csv` contains their aggregate inputs and raw JSON arrays remain available. `results/evaluation_summary.json` is the full machine-readable summary. Full pipeline and live regression commands are documented in `README.md`.

Resolved failures remain visible: initial missing Orderer capability and partially created project ledger, absent SDK helper at compile time, a malformed-signature unit-test exception path, initial deployment bundle/policy timing failures, and two failed API-proxy benchmark attempts. The latter returned 503 while direct loopback HTTP requests succeeded; the final harness uses loopback curl and internal JVM timers. Abandoned diagnostic requests are not benchmark samples. Native Python venv lacked ensurepip, so pinned plotting dependencies were installed only into this project's venv using an official PyPI wheel.

Final regression regenerated/signed real artifacts, redeployed the protected client, executed real operations, checked a benign unauthorized object, and created an actual omitted-config Pod that D3 repaired. No full teardown/rebuild of the shared cluster is performed. The complete experiment remains reproducible with the preserved project setup scripts, fixed software/images and explicit fresh-project cleanup procedure. Small sample sizes, sequential workload, local-node storage, static policy/keys, experimental chaincode transport and trusted-admin assumptions limit generalization.
