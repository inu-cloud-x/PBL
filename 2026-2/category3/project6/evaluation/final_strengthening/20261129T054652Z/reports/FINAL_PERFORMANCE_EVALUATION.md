# Strengthened performance evaluation

New protocol, run `20261129T054652Z`. It is not a direct improvement comparison with the old 15-run experiment.

## Controlled workload and independent units

Same Fabric network/contract/SDK, frozen application archive, identity, artifact bytes, Java base digest, master-node placement, native container restrictions, 1 CPU and 512 MiB limit. B0/B2/B3/B4 use channelguard-manual; B5 uses the immutable selected namespace. Equivalent signed namespace-specific metadata and trusted contexts are necessary; their difference is recorded. Namespace network isolation is matched. Configurations are shuffled in ten paired blocks. All 74 test Pods have fresh UIDs and fresh measurement JVMs; one same idle service JVM is present in each container so runtime startup/D3 can be checked. The measurement JVM uses 192 MiB maximum heap. The old experiment used the in-service JVM benchmark and different warm-up/sample counts, so old/new percentages are not interpreted as implementation improvements.

50 sequential independent runs (10/configuration), 10 warm-up + 50 measured restorations/run, 5 unmeasured transfer/query warm-ups on each worker, 50 measured transfers + 50 queries/run. Policy/public key/context initialization is outside repeated restoration timing and common setup loads these classes in every arm. The native filter factory is installed in the harness even for B0, where no D1 policy scope is active and zero native callbacks are recorded. Thus B0 is the unchanged SDK through a common measurement harness, rather than a pristine SDK-only JVM. The new instrumented path reads once, calls the unchanged Integrity.verify / Enforcer.restore / SDK methods and reproduces the frozen post-identity checks on the same bytes. Actual complete frozen Integrity.restore is separately exercised for guarded startup and functional/security tests. No SDK or protection module is edited for timers.

Read, manifest verification, SDK restoration and post checks are timed directly. SHA-256, Ed25519 and complete-manifest diagnostics are separate overlapping work, not extra additive stages or costs inferred by subtracting noisy configurations. SHA-256 diagnostic includes instance acquisition/digest; Ed25519 diagnostic times verify only, after verifier creation, key setup and message update. Native callback time is a nested component. B0 diagnostic verification is not active D2 enforcement.

| Config | Complete restore mean ms | Transfer mean ms | Transfer pooled median / p95 / p99 ms | Sequential mixed-workload TPS | Pod Ready s |
|---|---|---|---|---|---|
| B0 | 4.313 | 248.064 | 241.297 / 291.458 / 313.635 | 3.810 | 12.400 |
| B2 | 5.469 | 250.207 | 240.743 / 300.294 / 321.377 | 3.781 | 12.900 |
| B3 | 13.270 | 246.705 | 240.317 / 291.765 / 310.649 | 3.832 | 12.600 |
| B4 | 12.964 | 247.884 | 240.298 / 291.869 / 312.611 | 3.820 | 12.500 |
| B5 | 12.340 | 247.374 | 240.450 / 295.498 / 315.249 | 3.822 | 12.800 |

New B5 versus new B0: restoration additional **8.027 ms** (**186.10%**); mean transfer change **-0.28%**; throughput reduction **-0.33%**. Negative values are observations, not a speedup claim. Paired block transfer-mean difference: -0.691 ms; 95% run-level t interval [-2.6460745758142106, 1.2644829078142008]. Read the numerical deltas with these intervals; no statistical equivalence or universal slowdown bound is established.

## Concurrent closed-loop workload

B0/B5 each run 1/2/4/8 workers in three fresh Pods per level: 24 additional runs and 1200 measured committed transfers plus 1200 measured queries. Each worker has a separate asset; offered requests, valid commits, failures, actual final owners and transaction IDs are recorded. Offered rate is the finite closed-loop issue rate, not a configured open-loop rate. Neither maximum throughput nor a saturation point is measured.

| Config | Workers | Commits / offered | TPS mean ± run SD | Latency pooled median / p95 ms | Failures |
|---|---|---|---|---|---|
| B0 | 1 | 150 / 150 | 3.758 ± 0.018 | 243.251 / 298.245 | 0 |
| B0 | 2 | 150 / 150 | 6.868 ± 0.174 | 282.057 / 318.855 | 0 |
| B0 | 4 | 150 / 150 | 11.395 ± 0.381 | 297.834 / 399.048 | 0 |
| B0 | 8 | 150 / 150 | 16.397 ± 1.366 | 389.189 / 462.412 | 0 |
| B5 | 1 | 150 / 150 | 3.777 ± 0.062 | 242.908 / 301.982 | 0 |
| B5 | 2 | 150 / 150 | 6.956 ± 0.078 | 277.946 / 321.738 | 0 |
| B5 | 4 | 150 / 150 | 11.304 ± 0.587 | 305.720 / 387.619 | 0 |
| B5 | 8 | 150 / 150 | 15.957 ± 0.647 | 405.319 / 485.680 | 0 |

| Workers | B5 transfer mean change | B5 throughput reduction | Paired block transfer delta ms [95% t interval, n=3] |
|---|---|---|---|
| 1 | -0.56% | -0.51% | -1.393 [-10.878, +8.091] |
| 2 | -1.33% | -1.29% | -3.660 [-23.449, +16.129] |
| 4 | +1.65% | +0.80% | +5.187 [-46.647, +57.021] |
| 8 | +4.50% | +2.68% | +17.219 [-12.188, +46.627] |

These level-specific comparisons retain all observations and small-sample uncertainty. The claim matrix's 5% point-estimate qualification rule is descriptive, not a statistical equivalence procedure or an acceptance requirement.

## Deployment and resources

Each configuration has 100 measured admission API dry-runs after 10 warm-ups. Roundtrip includes kubectl/process, API, transport and callback costs. Actual mutation/validation handler distributions are separate and can include reinvocation; their means cannot simply be added as one request's overhead. Pod Ready uses Kubernetes creation/Ready timestamps with one-second resolution. Application-only startup and create-to-Ready/deployment wall times are retained separately. Lifecycle wall times and controller recovery are in E3; scale-in measures the desired non-terminating live replica condition, not the last process's exit.

| Config | Admission successes | API roundtrip mean / p95 ms | Application startup mean ms | Deployment wall mean s |
|---|---|---|---|---|
| B0 | 100/100 | 218.675 / 239.222 | 7496.181 | 13.469 |
| B2 | 100/100 | 215.945 / 238.222 | 7545.924 | 13.528 |
| B3 | 100/100 | 216.165 / 234.670 | 7513.115 | 13.242 |
| B4 | 100/100 | 217.224 / 238.977 | 7518.920 | 13.477 |
| B5 | 100/100 | 229.022 / 251.748 | 7559.049 | 13.576 |

Allowed dry-run handler observations: mutation n=224, mean 1.315 ms, p95 2.193 ms; validation n=110, mean 0.665 ms, p95 0.992 ms. Handler records cover the retained controller log window, including reinvocations, rather than exactly one observation per API sample.

JVM CPU uses process CPU time over the measured transfer-and-query interval. Container CPU/throttling use cgroup counter deltas. Memory/heap samples are every 200ms: sample means and maxima are not continuous peaks. Heap values refer to the measurement JVM. Kernel memory.peak is separately labeled as the entire client-container lifetime (including the idle service/startup, excluding the separate init container). The same idle service JVM is included in all client-container measurements. Controller CPU, cgroup memory, process RSS and high-water values are measured separately every five seconds and include small exec-probe cost. No Metrics API or host configuration changes are required.

| Config | JVM / container CPU cores, mean | Heap sampled mean MiB | Container sampled mean / run-peak mean MiB | Maximum kernel lifetime peak MiB | Throttled time mean s |
|---|---|---|---|---|---|
| B0 | 0.3403 / 0.4043 | 29.67 | 306.66 / 311.79 | 320.13 | 1.002 |
| B2 | 0.3433 / 0.4084 | 29.76 | 307.88 / 313.31 | 319.74 | 0.999 |
| B3 | 0.3460 / 0.4095 | 29.47 | 303.92 / 308.16 | 316.20 | 0.975 |
| B4 | 0.3399 / 0.4036 | 29.74 | 306.87 / 311.49 | 320.34 | 0.857 |
| B5 | 0.3436 / 0.4038 | 29.45 | 306.66 / 312.42 | 320.11 | 0.975 |

Controller window: 611 samples; interval CPU mean 0.00902 cores; cgroup memory mean 8.38 MiB; sampled maximum 9.17 MiB; process RSS mean 12.04 MiB; kernel lifetime memory peak 11.68 MiB. This whole evaluation window includes idle time and probe costs and is not an isolated per-admission causal CPU estimate.

All raw arrays and slow samples are retained. Statistics include n, run count, mean, median, sample SD, p95/p99 and min/max. Confidence intervals use independent run means (t distribution), with n=10 sequential and n=3 concurrent; pooled per-JVM samples are not treated as independent. Small concurrent samples and tail estimates remain imprecise. Shared-cluster time/load, cached state and namespace differences limit causal generalization.

Data: `performance_run_level.csv`, `performance_summary.csv`, `E4_performance/sequential/`, `E4_performance/concurrent/`, `E4_performance/admission-*.json`, `raw/controller_resource_samples.json`, and `evaluation_summary.json`. Controller and client costs are not merged. Source/code hashes identify the evaluation-only instrumentation and frozen production archive.
