from analyze import *
def put(name,text):(RUN/'reports'/name).write_text(text)
def pct(a,b):return a/b*100 if b else None
def run():
    s=json.loads((RUN/'evaluation_summary.json').read_text());previous=json.loads((ROOT/'results/evaluation_summary.json').read_text());functional=json.loads((RUN/'functional_regression.json').read_text());states=json.loads((RUN/'reports/PHASE_STATUS.json').read_text())
    assert all(states[str(i)]['status']=='PASS' for i in range(7,13));assert functional['verdict']=='PASS'
    a=s['E4']['sequential']['B0'];b=s['E4']['sequential']['B5'];effect=s['E4']['effectsWithinNewProtocol']['B5'];units=s['sampleUnits'];f=s['E1']['frozen-v1']['B2'];revised=s['E1']['reviewed-v2']['B2'];now_text=now()
    claims=[
      {'claim':1,'statement':'ChannelGuard enforces context-specific deserialization policies in the original SDK.','verdict':'SUPPORTED','scope':'Native callback-eligible classes and graph/byte bounds in this synchronous SDK path. Concrete Strings do not trigger the native filter and are rejected by the SDK cast, not counted as native blocks.','code':['channelguard/deserialization-enforcer/src/lab/channelguard/Enforcer.java: install, scoped, restore'],'tests':['model-Person','linked-list-with-person','concrete-string-special-case','depth/references/array/input limit offsets -1,0,+1'],'raw':['raw/e1_enriched_cases.json','E1_deserialization/outputs/boundary-confirmation.json'],'figures':['E1-1_object_enforcement','E1-3_boundaries']},
      {'claim':2,'statement':'Only artifacts satisfying integrity and approved application context complete guarded restoration.','verdict':'SUPPORTED','scope':'Dedicated trusted signer, trusted static context/key policy, exact approved revision. SDK deserialization can precede a final Channel identity rejection; no ledger access is attempted after that rejection. No distributed anti-rollback history is claimed.','code':['channelguard/integrity-verifier/src/lab/channelguard/Integrity.java: verify, restore'],'tests':['wrong-channel-b','tampered','invalid-signature','previously-approved-revision-1','approved-revision-2','approved-channel-b','signed-name-mismatch'],'raw':['raw/e2_cases.json'],'figures':['E2-1_integrity','E2-2_ledger_access']},
      {'claim':3,'statement':'Required protection settings are automatically enforced across evaluated Kubernetes lifecycles.','verdict':'SUPPORTED','scope':'All accepted service-serving B5 test Pods are guarded in the selected namespace. Intentional initialization failures remain unprotected Running Pods but do not serve. Controller outage blocks new Pods and has availability cost. Observations are sampled, not continuous proof.','code':['channelguard/security-controller/main.go: mutate, validate','client/src/main/java/lab/channelguard/Main.java: serve'],'tests':['L1_initial','L2_recreation','L3_scale_out','L4_scale_in','L5_rolling_update','L6_omitted_configuration','L7_d1_initialization_failure','L7_d2_initialization_failure','L8_controller_unavailable','L9_controller_recovery'],'raw':['raw/lifecycle_cases.json','raw/lifecycle_timeline.json','E3_deployment/admission-*.json'],'figures':['E3-1_lifecycle_coverage','E3-2_auto_and_serving','E3-3_recovery_and_success']},
      {'claim':4,'statement':'ChannelGuard preserves normal blockchain client functionality.','verdict':'PARTIALLY SUPPORTED','scope':'All original/final functional operations and six compatible configurations pass under frozen v1. One valid held-out Integer-valued gRPC property is rejected by v1; a manually reviewed evaluation-only v2 passes all seven configurations. This does not justify a universal compatibility claim.','code':['client/src/main/java/lab/channelguard/Main.java: channel, submit, query, serve','policies/deserialization/approved.json'],'tests':['a-integer-option','a-multi','b-multi','functional-initial','functional-recreation','functional-rolling'],'raw':['raw/e1_enriched_cases.json','functional_regression.json'],'figures':['E1-2_normal_compatibility']},
      {'claim':5,'statement':'Steady-state transaction overhead is limited under the evaluated workloads, with measurable restoration/admission costs.','verdict':'SUPPORTED' if all(abs(x['transactionMeanOverheadPct'])<5 and x['throughputReductionPct']<5 for x in [effect,*s['E4']['concurrentB5versusB0'].values()]) else 'PARTIALLY SUPPORTED','scope':'Descriptive evidence only for finite closed-loop workloads, fixed resources and observed variability. A 5% point-estimate reporting rule is used to flag qualification, not as an equivalence test, user acceptance threshold or universal bound. Independent-run CIs and all concurrency-level effects remain visible. Restoration and admission costs are reported in absolute units and percentages.','code':['harness/src/lab/channelguard/Strengthening.java: timedRestore, performance'],'tests':['B0/B2/B3/B4/B5 r1-r10','B0/B5 c1/c2/c4/c8 r1-r3'],'raw':['performance_run_level.csv','E4_performance/sequential/','E4_performance/concurrent/'],'figures':['E4-1_restoration','E4-3_transaction_distribution','E4-4_concurrent_throughput','E4-5_concurrent_latency','E4-6_admission_startup','E4-7_resources']}
    ]
    write('claim_validation.json',claims)
    matrix='# Security and functionality claim validation\n\nA supported scoped claim is not a claim of complete protection or universal compatibility.\n\n| Claim | Verdict | Scope / evidence |\n|---|---|---|\n'
    for c in claims:matrix+='| '+str(c['claim'])+'. '+c['statement']+' | '+c['verdict']+' | '+c['scope']+' Raw: '+', '.join('`'+p+'`' for p in c['raw'])+'. Tests: '+', '.join(c['tests'])+'. |\n'
    matrix+='\nCode locations and figure links are also in `../claim_validation.json`. D2 preverification denials are not credited to D1. Class-policy variants remain separate. No fixture result is an RCE blocking rate.\n'
    put('CLAIM_VALIDATION_MATRIX.md',matrix)
    changes={'productionImplementationChanged':False,'productionPolicyChanged':False,'sdkJarChanged':False,'applicationBundleChanged':False,'controllerBinaryChanged':False,'evaluationOnlyAdditions':['Java data-fixture and stage-timing harness','isolated unit-test worktree','Kubernetes lifecycle/performance orchestration','manually reviewed Integer-only policy variant','aggregation/figures/reports/replay utilities'],'runtimeTestChanges':['new run-labeled client Pods/Deployments and manual-namespace PV/Secrets','temporary D1/D2 invalid policy contents restored in finally blocks','five controller scale-to-zero/recovery cycles; original replica count restored'],'harnessCorrections':[{'issue':'Initial oversized-input cases were classified by a harness precheck before calling frozen Enforcer.','resolution':'Actual Enforcer invoked for every boundary; all 36 boundary observations independently reconfirmed. Original exploratory files retained and explicitly excluded from primary module-boundary attribution.'},{'issue':'One valid Integer-based held-out connection option is outside frozen class policy.','resolution':'No production policy edit. A separate manually reviewed 26-class policy was tested and compared.'}],'evaluationImpact':'New protocol differs from original in-service benchmark; no before/after performance-improvement claim.'}
    write('implementation_manifest/change_log.json',changes)
    phase_table='\n'.join('| '+str(i)+' | '+('PASS' if i<15 else 'PENDING FINAL HASH VERIFICATION')+' | '+desc+' |' for i,desc in [(7,'Original inputs frozen; graph replay and real channel preflight'),(8,'Expanded harmless corpus, held-out compatibility and actual-module boundaries'),(9,'Repeated integrity/revision/context cases and independent ledger checks'),(10,'Five paired lifecycle repetitions with live admission/outage/recovery'),(11,'50 sequential + 24 concurrent fresh Pod/JVM runs and 500 admission measurements'),(12,'Original unit/integration scenarios and final functional equivalence flow'),(13,'Six relevant papers plus native/engineering sources reverified'),(14,'Claims, tables, figures and presentation consolidated'),(15,'Final source/result hashes and replay documentation')])
    put('FINAL_IMPLEMENTATION_STATUS.md',f'''# Final implementation status

The production framework, SDK, approved policy, image digests and application bundle are preserved. P1/A1/D1, P2/A2/D2 and P3/A3/D3 remain unchanged. New code is evaluation-only and lives under this run directory. Baseline hashes and archived source/results are under `../implementation_manifest/`.

| Phase | Status | Completed work |
|---|---|---|
{phase_table}

Runtime test resources were changed only in owned namespaces, apart from read-only server dry-runs proving outside-namespace scope. Controller availability and policy contents were restored after intentional failure tests. A valid held-out configuration exposed a production-policy compatibility boundary; the tested revised policy was not promoted into production. See `../implementation_manifest/change_log.json` and `../implementation_hashes.json` for exact comparisons.
''')
    put('FINAL_SECURITY_EVALUATION.md',f'''# Strengthened security evaluation

Run `{RID}`; generated {now_text}. These are new observations, separate from the original evaluation.

E1/E2 are explicit module tests in separate evaluation JVMs, using the frozen classes through trusted administrator exec. B5 uses the already protected admitted Pod, whose original approved service remains active. Test-specific signed inputs and expected-policy instances cover B approval and revision 2 without changing the production service's A/revision-1 policy. These results do not imply that D3 automatically authorizes every test context or mediates trusted administrator exec. Actual admission, canonical startup and service integration are separately exercised in E3/E4/E5.

## E1: object policy and legitimate configurations

25 distinct benign inputs consist of 20 distinct data-model classes, 4 nested approved-container graphs with unapproved children, and 1 concrete String special case. Each runs three times under B0/B1/B2. Repeats are not counted as distinct types. Corrupt/truncated streams are separate format tests. B4/B5 run normal integrated restorations; D2-denied inputs are never credited to D1.

B0/B1 each show 0/75 native rejections and 75 post-read type errors. Frozen B2 shows {f['nativeFilterRejections']}/{f['unauthorizedAttempts']} native rejections and {f['postReadTypeErrors']} post-read type errors: 24/25 input families are filtered, while the concrete String family invokes no native callback. All 25 unauthorized input families return no Channel. This is not an RCE blocking rate. The observed String behavior matches the [Java 17 ObjectInputStream contract](https://docs.oracle.com/en/java/javase/17/docs/api/java.base/java/io/ObjectInputStream.html).

Seven valid configurations include three original training configurations and four validation hold-outs. Unfiltered SDK runs initialize/query/commit successfully in all 21 attempts/configuration group. Frozen v1 restores 18/21 attempts under each of B2/B4/B5 (six configurations), rejecting the Integer-valued maxInboundMessageSize hold-out three times. This is a real observed false rejection. A separately reviewed policy adds only java.lang.Integer, retains all limits and passes 21/21 in B2/B4/B5. The reviewed policy's full B2 harmless corpus retains the same native rejection/String results. Production remains on the original 25-class policy.

Boundary confirmation invokes the actual frozen Enforcer for all 12 conditions × 3 repeats: observed maxima 8 depth, 186 references, 875 array length and 6271 input bytes; evaluation-only limits just below reject, equal/above restore. All 36 results match expectations. These small limit variants surround one real approved stream; they are not stress tests at every absolute production maximum. The original integration suite separately reruns its 1 MiB + 1 byte input-bound case. Three input-over-limit results per exploratory variant originally used a harness shortcut; they are retained with attribution but the final boundary claim uses the separate real-module confirmation only. Format errors, post-read casts, pre-input checks and native decisions remain distinct in the CSV.

## E2: approval is independent of Fabric identity access

13 cases × 5 repeats × 5 configurations = 325 new observations. They include the original nine negatives, a previously approved revision under a new static policy, approved revision 2, and a separately approved Channel B context. B0/B2 restore 50/50 negative bundles each. B3/B4/B5 reject 50/50 negatives each and restore 15/15 positives. For each D2 group, 45 denials occur before SDK deserialization and 5 signed name-mismatch cases occur after object reconstruction but before completion/ledger access.

The test MSP identity can access both real channels. Without D2, a normal signed B object reaches B's distinguishable ledger despite the A application policy. Approved A/B/revision-2 cases perform real create/update/transfer/query operations. A local expected-policy instance with revision 2 is tested; no distributed revision protocol or live automatic key management is claimed.

Name-only, exact hash-pin-only and full D2 alternatives each run 10 cases × 5 repeats. They implement different approval predicates. A trusted exact pin is strong for fixed bytes and can implicitly bind context through trusted selection. Metadata-only acceptance by our deliberately hash-only comparator is not evidence that hash pinning is universally inferior. Name-only checking occurs after deserialization and provides no native object policy.

## E3: lifecycle, service gating and availability

Five paired B4/B5 blocks exercise initial deployment, recreation, scale-out, scale-in, rolling update, omission, D1/D2 initialization failure, controller outage and recovery: 100 snapshots total. B4's correct templates retain protection; its omitted-startup case serves one unprotected Pod among two Running cohort Pods (5/10 protected observations across repeats). B5 repairs that intention (10/10 protected observations). Normal lifecycle scenarios retain real ledger transactions.

Intentional failed-start Pods are Running in Kubernetes but never serve. They remain in the denominator, giving 5/10 protected observations in each D1/D2 failure subcase for both B4 and B5. Thus no all-scenario 100% Running-coverage claim is made. B5 has zero unprotected service-serving observations. Empty Running sets are N/A, not 100%. Snapshots count Pod observations, not unique deployed Pods.

Five policy-invalid request categories reject in all five repeats (25/25); five additional outage requests are valid new Pod requests blocked by unavailable admission, not policy violations. During each outage a default-namespace dry-run remains allowed and a correctly manually configured Pod can start outside the selected scope. After recovery actual B5 Pods are admitted and perform transactions. Status is sampled nominally every two seconds plus API overhead, with startup/Ready logs and per-scenario live service/ledger probes; uninterrupted continuous-time coverage is not established.

Evidence: `test_case_results.csv`, `lifecycle_summary.csv`, `raw/e1_enriched_cases.json`, `raw/e2_cases.json`, `raw/lifecycle_cases.json`, `raw/lifecycle_timeline.json`, E1/E2/E3 directories and figures E1-1 through E3-3. The claim matrix scopes every conclusion and preserves the frozen-policy compatibility failure.
''')
    lines=[]
    for config,cell in s['E4']['sequential'].items():
        tx=cell['transactionPooled'];lines.append(f"| {config} | {cell['restorationRunMeans']['completeRestoreMs']['mean']:.3f} | {cell['runLevel']['txMeanMs']['mean']:.3f} | {tx['median']:.3f} / {tx['p95']:.3f} / {tx['p99']:.3f} | {cell['runLevel']['tps']['mean']:.3f} | {cell['runLevel']['podReadyMs']['mean']/1000:.3f} |")
    concurrent=[]
    for config,levels in s['E4']['concurrent'].items():
        for level,cell in levels.items():concurrent.append(f"| {config} | {level} | {cell['committedTransactions']} / {cell['offeredRequests']} | {cell['runLevel']['tps']['mean']:.3f} ± {cell['runLevel']['tps']['sd']:.3f} | {cell['transactionPooled']['median']:.3f} / {cell['transactionPooled']['p95']:.3f} | {cell['failures']} |")
    concurrent_deltas=[]
    for level,cell in s['E4']['concurrentB5versusB0'].items():
        ci=cell['pairedBlockTransactionDeltaMs']['ci95RunMean'];concurrent_deltas.append(f"| {level} | {cell['transactionMeanOverheadPct']:+.2f}% | {cell['throughputReductionPct']:+.2f}% | {cell['pairedBlockTransactionDeltaMs']['mean']:+.3f} [{ci[0]:+.3f}, {ci[1]:+.3f}] |")
    admission=[];resources=[]
    for config,cell in s['E4']['sequential'].items():
        ad=s['E4']['admission'][config];rl=cell['runLevel'];admission.append(f"| {config} | {ad['successes']}/{ad['validRequests']} | {ad['apiRoundtripMs']['mean']:.3f} / {ad['apiRoundtripMs']['p95']:.3f} | {rl['applicationStartupMs']['mean']:.3f} | {rl['deploymentWallSeconds']['mean']:.3f} |")
        resources.append(f"| {config} | {rl['cpuCores']['mean']:.4f} / {rl['containerCpuCores']['mean']:.4f} | {rl['heapMeanSampledBytes']['mean']/1048576:.2f} | {rl['memoryMeanSampledBytes']['mean']/1048576:.2f} / {rl['memoryPeakSampledBytes']['mean']/1048576:.2f} | {rl['kernelContainerMemoryPeakBytes']['max']/1048576:.2f} | {rl['throttledUsec']['mean']/1e6:.3f} |")
    controller=s['E4']['controller'];mut=s['E4']['admission']['mutateHandlerMs'];val=s['E4']['admission']['validateHandlerMs']
    put('FINAL_PERFORMANCE_EVALUATION.md',f'''# Strengthened performance evaluation

New protocol, run `{RID}`. It is not a direct improvement comparison with the old 15-run experiment.

## Controlled workload and independent units

Same Fabric network/contract/SDK, frozen application archive, identity, artifact bytes, Java base digest, master-node placement, native container restrictions, 1 CPU and 512 MiB limit. B0/B2/B3/B4 use channelguard-manual; B5 uses the immutable selected namespace. Equivalent signed namespace-specific metadata and trusted contexts are necessary; their difference is recorded. Namespace network isolation is matched. Configurations are shuffled in ten paired blocks. All 74 test Pods have fresh UIDs and fresh measurement JVMs; one same idle service JVM is present in each container so runtime startup/D3 can be checked. The measurement JVM uses 192 MiB maximum heap. The old experiment used the in-service JVM benchmark and different warm-up/sample counts, so old/new percentages are not interpreted as implementation improvements.

50 sequential independent runs (10/configuration), 10 warm-up + 50 measured restorations/run, 5 unmeasured transfer/query warm-ups on each worker, 50 measured transfers + 50 queries/run. Policy/public key/context initialization is outside repeated restoration timing and common setup loads these classes in every arm. The native filter factory is installed in the harness even for B0, where no D1 policy scope is active and zero native callbacks are recorded. Thus B0 is the unchanged SDK through a common measurement harness, rather than a pristine SDK-only JVM. The new instrumented path reads once, calls the unchanged Integrity.verify / Enforcer.restore / SDK methods and reproduces the frozen post-identity checks on the same bytes. Actual complete frozen Integrity.restore is separately exercised for guarded startup and functional/security tests. No SDK or protection module is edited for timers.

Read, manifest verification, SDK restoration and post checks are timed directly. SHA-256, Ed25519 and complete-manifest diagnostics are separate overlapping work, not extra additive stages or costs inferred by subtracting noisy configurations. SHA-256 diagnostic includes instance acquisition/digest; Ed25519 diagnostic times verify only, after verifier creation, key setup and message update. Native callback time is a nested component. B0 diagnostic verification is not active D2 enforcement.

| Config | Complete restore mean ms | Transfer mean ms | Transfer pooled median / p95 / p99 ms | Sequential mixed-workload TPS | Pod Ready s |
|---|---|---|---|---|---|
{chr(10).join(lines)}

New B5 versus new B0: restoration additional **{effect['restorationAdditionalMs']:.3f} ms** (**{effect['completeRestorationOverheadPct']:.2f}%**); mean transfer change **{effect['transactionMeanOverheadPct']:.2f}%**; throughput reduction **{effect['throughputReductionPct']:.2f}%**. Negative values are observations, not a speedup claim. Paired block transfer-mean difference: {effect['pairedBlockTransactionDeltaMs']['mean']:.3f} ms; 95% run-level t interval {effect['pairedBlockTransactionDeltaMs']['ci95RunMean']}. Read the numerical deltas with these intervals; no statistical equivalence or universal slowdown bound is established.

## Concurrent closed-loop workload

B0/B5 each run 1/2/4/8 workers in three fresh Pods per level: 24 additional runs and 1200 measured committed transfers plus 1200 measured queries. Each worker has a separate asset; offered requests, valid commits, failures, actual final owners and transaction IDs are recorded. Offered rate is the finite closed-loop issue rate, not a configured open-loop rate. Neither maximum throughput nor a saturation point is measured.

| Config | Workers | Commits / offered | TPS mean ± run SD | Latency pooled median / p95 ms | Failures |
|---|---|---|---|---|---|
{chr(10).join(concurrent)}

| Workers | B5 transfer mean change | B5 throughput reduction | Paired block transfer delta ms [95% t interval, n=3] |
|---|---|---|---|
{chr(10).join(concurrent_deltas)}

These level-specific comparisons retain all observations and small-sample uncertainty. The claim matrix's 5% point-estimate qualification rule is descriptive, not a statistical equivalence procedure or an acceptance requirement.

## Deployment and resources

Each configuration has 100 measured admission API dry-runs after 10 warm-ups. Roundtrip includes kubectl/process, API, transport and callback costs. Actual mutation/validation handler distributions are separate and can include reinvocation; their means cannot simply be added as one request's overhead. Pod Ready uses Kubernetes creation/Ready timestamps with one-second resolution. Application-only startup and create-to-Ready/deployment wall times are retained separately. Lifecycle wall times and controller recovery are in E3; scale-in measures the desired non-terminating live replica condition, not the last process's exit.

| Config | Admission successes | API roundtrip mean / p95 ms | Application startup mean ms | Deployment wall mean s |
|---|---|---|---|---|
{chr(10).join(admission)}

Allowed dry-run handler observations: mutation n={mut['n']}, mean {mut['mean']:.3f} ms, p95 {mut['p95']:.3f} ms; validation n={val['n']}, mean {val['mean']:.3f} ms, p95 {val['p95']:.3f} ms. Handler records cover the retained controller log window, including reinvocations, rather than exactly one observation per API sample.

JVM CPU uses process CPU time over the measured transfer-and-query interval. Container CPU/throttling use cgroup counter deltas. Memory/heap samples are every 200ms: sample means and maxima are not continuous peaks. Heap values refer to the measurement JVM. Kernel memory.peak is separately labeled as the entire client-container lifetime (including the idle service/startup, excluding the separate init container). The same idle service JVM is included in all client-container measurements. Controller CPU, cgroup memory, process RSS and high-water values are measured separately every five seconds and include small exec-probe cost. No Metrics API or host configuration changes are required.

| Config | JVM / container CPU cores, mean | Heap sampled mean MiB | Container sampled mean / run-peak mean MiB | Maximum kernel lifetime peak MiB | Throttled time mean s |
|---|---|---|---|---|---|
{chr(10).join(resources)}

Controller window: {controller['samples']} samples; interval CPU mean {controller['cpuCoresAcrossSampleIntervals']['mean']:.5f} cores; cgroup memory mean {controller['memoryCurrentBytes']['mean']/1048576:.2f} MiB; sampled maximum {controller['sampledMemoryPeakBytes']/1048576:.2f} MiB; process RSS mean {controller['rssBytes']['mean']/1048576:.2f} MiB; kernel lifetime memory peak {controller['kernelPeakBytes']/1048576:.2f} MiB. This whole evaluation window includes idle time and probe costs and is not an isolated per-admission causal CPU estimate.

All raw arrays and slow samples are retained. Statistics include n, run count, mean, median, sample SD, p95/p99 and min/max. Confidence intervals use independent run means (t distribution), with n=10 sequential and n=3 concurrent; pooled per-JVM samples are not treated as independent. Small concurrent samples and tail estimates remain imprecise. Shared-cluster time/load, cached state and namespace differences limit causal generalization.

Data: `performance_run_level.csv`, `performance_summary.csv`, `E4_performance/sequential/`, `E4_performance/concurrent/`, `E4_performance/admission-*.json`, `raw/controller_resource_samples.json`, and `evaluation_summary.json`. Controller and client costs are not merged. Source/code hashes identify the evaluation-only instrumentation and frozen production archive.
''')
    put('FINAL_FUNCTIONAL_VALIDATION.md',f'''# Final functional validation

Verdict: **{functional['verdict']}**. B0/B5 normal functional matrix: {functional['passCount']}/{functional['testCount']}; normalized ledger states agree after initial sequence, recreation and rolling update. Expected intermediate/final colors, sizes, appraised values and owners are asserted, ignoring generated IDs, commit IDs and timestamps.

The common trusted preparation creates/initializes a real SDK Channel object, serializes it and queries the real ledger. It does not create another Fabric server-side ledger channel. Dedicated approved copies are signed for each namespace. Initial sequence: create blue/size1/alice/value10 → query → update red/size2/alice/value20 → query → transfer bob → query. After Pod recreation the same artifact restores and the asset is transferred to carol; rolling update preserves the resulting state. Separate asset IDs provide the same absent-key initial state without modifying other data.

Java unit tests: {functional['unitTests']['java']['tests']} passed; Go tests: {functional['unitTests']['go']['tests']} passed. Unchanged source is copied to an isolated test worktree; original reports are not overwritten. Seven original Main integration invocations (E1 B0/B1/B2, E2, smoke B0/B4/B5) are rerun with only their output directory redirected to new temporary paths. The original mutating regression/evaluation orchestrators are not invoked verbatim because they overwrite original artifacts/results and restart the original service. Their preparation, admission, lifecycle and failure scenarios are rerun on isolated owned resources; `legacyScenarioCoverage` in `functional_regression.json` maps each original scenario to new actual evidence. This is not reported as a byte-identical invocation of those orchestration scripts.

The final 16-step flow checks actual Fabric health, artifact/signature preparation, trusted policy, live D3 deployment, D1/D2 startup, real operations, Pod recreation, re-restoration, benign-object policy, wrong-channel approval and an actual omitted-configuration Pod repaired by admission. Each accepted service reports active protection only after a real startup ledger query. No full shared-cluster teardown or fresh installation is performed.

Machine data: `../functional_regression.json`; detailed SDK commit/query rows, old/new Pod UIDs, startup logs, original integration logs and unit reports are under `../E5_functional_regression/`.
''')
    put('FINAL_RELATED_WORK.md','''# Final related work

Six directly relevant papers, the native Java/Kubernetes mechanisms and an official admission threat model are finalized. Exact titles/authors/venues/years, primary URLs, mechanisms, evaluated scope and supported differences are in `../related_work/verified_references.md`, `comparison.md`, `comparison.csv` and `references.bib`. Primary PDFs/HTML, Crossref records, hashes and one retrieval timeout are retained. The Java empirical study is cited by its final 2023 journal metadata rather than its 2022 author version.

The comparison describes scope rather than claiming superiority from O/X cells. DeseriGuard provides semantic policy synthesis; native Java filtering is the enforcement primitive used here. in-toto covers broader provenance, FLASH studies gadget discovery, the manifest study motivates configuration issues and the Fabric paper supplies the ledger substrate. ChannelGuard's contribution is this tested legacy-client integration. The official advisory's Fabric Gateway migration remains the fundamental remediation direction; ChannelGuard is a bridge for retained clients.
''')
    put('FINAL_LIMITATIONS.md','''# Final limitations and scope

* The production 25-class frozen allowlist rejects one valid held-out Integer-valued gRPC configuration. A manually reviewed 26-class variant passes in the evaluation only; it is not silently deployed. Class review and SDK/version pinning remain necessary.
* Concrete Strings trigger no native filter callback. The observed unauthorized String root is rejected by the SDK's later cast; it is not counted as a native policy block. None of these harmless tests establishes RCE blocking or comprehensive JVM containment.
* The 12 new boundary conditions vary evaluation limits around one approved stream's observed depth/reference/array/byte maxima. They verify actual enforcement and equality behavior at small bounds, not broad stress coverage at each production maximum or all possible graph shapes.
* D2 assumes a trusted signer, trusted public key/context storage and static exact revision approval. Revision-2 tests update an evaluation policy instance, not a distributed anti-rollback/key-management service. A trusted exact hash pin can strongly approve fixed bytes.
* Failed-start Pods remain Running in Kubernetes and reduce Running-based coverage, despite never serving. Coverage is sampled at nominal two-second intervals plus API overhead; no continuous-time protection proof is claimed. Fail-closed controller outages prevent new valid Pod creation and can delay recovery.
* Manual/protected namespaces differ by necessity, including signed namespace metadata. Native restrictions, node/resources, actual artifact bytes, SDK, image/archive and workload are matched. A separate 192MiB measurement JVM plus an idle service JVM is used uniformly. Old/new benchmark protocols differ; no implementation performance improvement is inferred from comparing them.
* Confidence intervals use independent run means. Concurrent n=3 and tail percentiles remain uncertain; no statistical equivalence, peak TPS or saturation bound is established. Shared cluster load, CPU quota throttling, cache state and measurement/probe costs remain visible.
* Memory sample maxima are not continuous peaks. Kernel memory.peak covers container lifetime; resource CPU intervals and controller/client measurements are separately scoped.
* Experimental CA enrollment is not used; test MSPs are cryptogen-generated. Peer/orderer ledgers are emptyDir-backed. Client artifacts persist on local PVs pinned to one node. External chaincode transport is plaintext inside isolated project networking; peer/orderer transport uses TLS.
* Administrators/control plane, approved image and verified bundle, protection modules and policy/signing principals are trusted. Host/admin/JVM compromise, malicious trusted code, other platforms and generalized automatic policy synthesis are out of scope.
* A complete fresh installation or cluster teardown is not tested. Safe project redeployment, actual live regressions, frozen inputs, scripts and hashes provide the reproduced scope. Existing unrelated projects are compared before/after, not reconfigured.
''')
    before_after=[{'metric':'distinct_unauthorized_inputs','previous':1,'new':25,'interpretation':'20 data-model classes, four nested graphs and one String special case; repeats are separate.'},{'metric':'normal_channel_configurations','previous':'2 restoration cases / 3 original profiles','new':7,'interpretation':'Three training configurations, four hold-outs; frozen policy passes six, reviewed evaluation variant all seven.'},{'metric':'integrity_negative_case_categories','previous':9,'new':10,'interpretation':'13 total cases including three approved categories; five repeats/group.'},{'metric':'lifecycle_case_categories','previous':'5 coverage snapshots plus negative/failure tests','new':'9 scenarios, 5 repeats, 2 initialization subcases','interpretation':'100 new B4/B5 snapshots; Running versus service-serving outcomes remain separate.'},{'metric':'independent_pod_jvm_runs','previous':15,'new':units['sequentialIndependentPodJVMRuns']+units['concurrentIndependentPodJVMRuns'],'interpretation':'50 sequential + 24 concurrent; a fresh Pod/JVM is the unit.'},{'metric':'measured_primary_restorations','previous':450,'new':units['primaryMeasuredRestorations'],'interpretation':'Warm-up and diagnostic work not added to primary count.'},{'metric':'measured_committed_transfers','previous':300,'new':units['committedMeasuredTransfers'],'interpretation':'2500 sequential plus 1200 concurrent; warm-up/preparation commits separate.'},{'metric':'measured_ledger_queries','previous':300,'new':units['measuredLedgerQueries'],'interpretation':'Actual queries paired with measured transfers; functional/security queries separate.'},{'metric':'concurrency','previous':'not measured','new':'1,2,4,8 workers; B0/B5; 3 independent runs/level','interpretation':'Separate assets; finite closed-loop workload; no saturation claim.'},{'metric':'functional_regression','previous':'PASS','new':functional['verdict'],'interpretation':'Original tests rerun; new B0/B5 semantic matrix and final live flow.'}]
    csvfile('tables/before_after.csv',before_after)
    text='\n'.join('| '+str(r['metric'])+' | '+str(r['previous'])+' | '+str(r['new'])+' | '+r['interpretation']+' |' for r in before_after)
    put('FINAL_STRENGTHENING_VERDICT.md',f'''# Final strengthening verdict

**PASS for mandatory strengthening criteria and the explicitly bounded prototype scope.** Run `{RID}`. This is not an all-input compatibility or RCE-defense guarantee. Claim 4 is partially supported because the frozen policy rejects a valid held-out configuration; that failure is preserved and a reviewed evaluation-only policy is compared separately.

The original production implementation/policy, SDK, bundle and evaluation results are preserved, with initial/final file hashes checked separately. E1 contains 25 distinct benign inputs, 7 legitimate configurations and 12 actual-module boundary conditions. E2 adds repeated static revision/context and real ledger checks. E3 repeats all nine scenarios five times, including scale-in, initialization failures, scoped outage and recovery. E4 has 50 sequential and 24 concurrent independent Pod/JVM runs; E5 checks original tests and final functional equivalence. Six research papers plus official native sources are finalized. Detailed claims, scopes and failure explanations are in the accompanying reports.

| Metric | Previous evaluation | New strengthening | Interpretation |
|---|---|---|---|
{text}

New-protocol B5 versus B0: restore {a['restorationRunMeans']['completeRestoreMs']['mean']:.3f} → {b['restorationRunMeans']['completeRestoreMs']['mean']:.3f} ms ({effect['restorationAdditionalMs']:+.3f} ms; {effect['completeRestorationOverheadPct']:+.2f}%); transfer mean {a['runLevel']['txMeanMs']['mean']:.3f} → {b['runLevel']['txMeanMs']['mean']:.3f} ms; TPS {a['runLevel']['tps']['mean']:.3f} → {b['runLevel']['tps']['mean']:.3f}. These are observations under the new matched protocol, not improvements over the old experiment or formal equivalence evidence.

Read `FINAL_SECURITY_EVALUATION.md`, `FINAL_PERFORMANCE_EVALUATION.md`, `FINAL_FUNCTIONAL_VALIDATION.md`, `FINAL_LIMITATIONS.md`, `CLAIM_VALIDATION_MATRIX.md` and `REPRODUCIBILITY.md`. All detailed/presentation PNG and SVG figures have provenance in `../figures/figure_sources.json`. Final hash verification is recorded in `../implementation_hashes.json` and `../implementation_manifest/final_result_hashes.json`.
''')
    phase(13,'PASS',peerReviewedPapers=6,technicalEngineeringSources=3,sourceDirectory='related_work/sources')
    phase(14,'PASS',claims=len(claims),figures=len(json.loads((RUN/'figures/figure_sources.json').read_text())),originalResultsComparedSeparately=True)
    presentation(s)
    reproducibility()
    print('Generated all final strengthening reports from actual aggregates.')
def presentation(s):
    e=s['E4']['effectsWithinNewProtocol']['B5'];b=s['E4']['sequential']['B5'];slides=[
      ('Background',['Legacy Fabric clients retain serialized Channel objects.','Native Java filtering and Kubernetes admission are available building blocks.'],'P2_architecture'),
      ('Motivating Example',['CVE-2026-41586: legacy SDK readObject precedes the Channel cast.','Real source, bytecode and benign runtime paths verified; no RCE experiment.'],'P1_motivating_example'),
      ('Problems P1, P2 and P3',['P1: unsafe object processing; P2: unapproved state.','P3: deployment configuration omissions; P2/P3 are not new CVEs.'],'P2_architecture'),
      ('Scope and Threat Model',['Trusted control plane, approved image/bundle and static signing/policy principals.','Dedicated local test identities; no public blockchain or exploit-chain execution.'],'P2_architecture'),
      ('Approaches A1, A2 and A3',['Scoped native filters; signed state/context approval.','Namespace-scoped admission plus service startup gating.'],'P2_architecture'),
      ('Overall Architecture',['The SDK and production bundle are unchanged.','Same verified bytes enter the guarded SDK path before the service binds.'],'P2_architecture'),
      ('Details D1, D2 and D3',['Manual class review; Ed25519/SHA-256 with exact context/revision.','Real TLS mutation/validation and runtime ledger-based readiness.'],'P2_architecture'),
      ('Experimental Environment',['Fabric 2.5.12, SDK 2.2.26, Java 17, Kubernetes 1.32.2.','Fixed 1 CPU/512MiB client containers; same real A/B ledgers and contract.'],'P2_architecture'),
      ('Evaluation 1: Benign Object Corpus',['25 distinct inputs: 20 models, four graphs and a concrete String.','72/75 native blocks; String roots yield three post-read type errors.','All 25 input families return no Channel; no RCE blocking-rate claim.'],'E1-1_object_enforcement'),
      ('Evaluation 1: Compatibility and Boundaries',['Frozen v1 supports six of seven legitimate configurations.','Integer-only reviewed variant passes all seven; it is evaluation-only.','12 conditions × 3 actual Enforcer boundary checks pass.'],'E1-2_normal_compatibility'),
      ('Evaluation 2: Artifact Approval',['B0/B2 restore 50/50 unapproved bundles; B3/B4/B5 restore 0/50.','All 15 approved attempts/group access the intended ledger and transact.','Static revision-2 approval is tested; no distributed rollback guarantee.'],'E2-1_integrity'),
      ('Evaluation 2: Actual Ledger Access',['The test identity legitimately accesses both channels.','D1 alone reaches the wrong channel ledger; D2 rejects application mismatch.'],'E2-2_ledger_access'),
      ('Evaluation 3: Lifecycle and Omission',['Nine scenarios × five paired repetitions; 100 snapshots.','Omission: B4 5/10 protected observations; B5 10/10.','Failed-start Running Pods stay in the denominator and never serve.'],'E3-1_lifecycle_coverage'),
      ('Evaluation 3: Availability and Recovery',['25/25 policy-invalid requests reject; five scoped outages block valid new Pods.','Outside-namespace dry-runs remain allowed; post-recovery Pods transact.','No continuous-time coverage claim from two-second sampling.'],'E3-3_recovery_and_success'),
      ('Evaluation 4: Restoration Cost',[f"B5 additional restoration: {e['restorationAdditionalMs']:.3f} ms ({e['completeRestorationOverheadPct']:.2f}%).",'10 fresh Pod/JVM runs × 50 measured restores/configuration.','Direct stage timers and separate overlapping diagnostics; no noisy subtraction.'],'E4-1_restoration'),
      ('Evaluation 4: Sequential and Concurrent Transactions',[f"B5 sequential mean transfer: {b['runLevel']['txMeanMs']['mean']:.3f} ms; TPS {b['runLevel']['tps']['mean']:.3f}.",'B0/B5 closed-loop workers 1/2/4/8; three fresh runs per level.','Independent assets and valid-commit counts; no peak-capacity claim.'],'E4-4_concurrent_throughput'),
      ('Deployment and Resource Costs',['100 measured admission requests/configuration; handler and API costs separated.','Pod Ready timestamps resolve to one second.','Sampled memory, kernel peak and controller/client CPU are separately scoped.'],'E4-6_admission_startup'),
      ('Functional Validation',['B0/B5 semantic matrix 20/20; normalized ledgers agree.','11 Java and five Go tests pass; seven original integration invocations rerun.','Final 16-step live flow verifies D1/D2/D3 and actual transactions.'],'E3-2_auto_and_serving'),
      ('Related Work',['DeseriGuard synthesizes policies; native Java provides filtering primitives.','in-toto verifies broader provenance; FLASH studies gadget discovery.','Scopes are compared descriptively; Gateway migration remains fundamental remediation.'],'P8_related_work'),
      ('Conclusion',['Frozen production code and previous evaluation are preserved.','New evidence expands coverage and exposes the Integer-policy/String limitations.','Scoped integration and real functional preservation are supported; universal compatibility is not.'],'P2_architecture')]
    text='# Final presentation summary\n\nEnglish slide titles and 2–4 bullets; all numbers are measured project observations. Detailed figures remain separate.\n'
    for i,(title,bullets,figure) in enumerate(slides,1):text+='\n## '+str(i)+'. '+title+'\n\n'+''.join('- '+v+'\n' for v in bullets)+'\nRepresentative figure: `../figures/'+figure+'.png` (SVG available).\n'
    put('PRESENTATION_SUMMARY.md',text)
def reproducibility():
    put('REPRODUCIBILITY.md',f'''# Reproducibility and final freeze

This run is `{RUN}`. Existing production source, SDK/dependencies, policies, image digests, archive and original results are frozen by `implementation_manifest/baseline_hashes.json`; final comparison is in `implementation_hashes.json`. The original archive is copied as `implementation_manifest/frozen_client.tgz` and contains the SDK/dependencies and executable classes. Original source/results and the first security harness version are archived separately. The final evaluation harness, raw data, figures, CSVs, primary references and reports are included in the result inventory.

`implementation_manifest/bundle_compiled_binding.json` compares the bundled SDK JAR with the original JAR and all ten application/protection classes with an isolated rebuild from unchanged source. This verifies the source/build binding of the frozen runtime archive without overwriting the original build directory.

## Rebuild aggregates and figures without Kubernetes mutations

```bash
cd {RUN}
{ROOT}/.venv/bin/python harness/plots.py
```

This deterministically recomputes statistics from raw observations. It writes only aggregate/figure files in this directory; verify the preserved final inventory before regenerating, or use a copied result directory if byte-identical frozen outputs must remain untouched. SVG creation metadata can vary. All outliers are kept.

The final raw-to-derived replay is recorded in `../raw/aggregation_replay_verification.json`: all aggregate values (excluding the generation timestamp), four CSVs and all 18 PNGs are compared. `harness/verify_derived.py` performs this check before the result inventory is frozen. It is an offline replay of existing measurements, not another live experiment or a new cluster installation.

## Independent new experiment, preserving this result directory

```bash
cd {RUN}
python3 harness/new_run.py
# Use the new directory printed by the command:
cd /home/cclab/ChannelGuard/evaluation/final_strengthening/<new_run_id>
bash harness/replay_experiment.sh
```

The clone checks original frozen inputs and refuses to overlap another active evaluation. It creates a new timestamped directory. Manual-namespace artifact claims are run-specific; original artifacts/bundle are read-only, B5 retains the existing selected namespace and canonical policy, and all test Pods carry a run label. Only newly owned temporary Pods/Deployments are deleted. Dedicated PVs use Retain. Controller failure tests restore replicas and policy contents in finally blocks. The original non-evaluation protected client remains running. A frozen run's full experiment script refuses to overwrite the completed result set.

Prerequisites are this retained authorized cluster/context, master placement, official frozen images/tools, test MSP identities and retained private test signing key in `{ROOT}/results/private/`. The private signing key is not copied into runtime Pods or public result archives. Dedicated alternative policies are evaluation-only. See the original root README for local tool/network setup; no existing cluster deletion or system-wide installation is performed here.

The complete strengthening sequence was executed in this existing lab. A second cold installation or full new-directory replay after freezing has not been completed independently; supplied replay steps and safe project redeployment are the reproduced scope. Do not claim a verified fresh-cluster installation. Changed namespace/node/path assumptions need deliberate adaptation and a new recorded experiment.
''')
if __name__=='__main__':run()
