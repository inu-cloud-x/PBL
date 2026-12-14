import datetime,json,pathlib,statistics
ROOT=pathlib.Path(__file__).resolve().parents[1];RAW=ROOT/'evaluation/raw';s=json.loads((ROOT/'results/evaluation_summary.json').read_text())
read=lambda name:json.loads((RAW/(name+'.json')).read_text())
admission=read('admission-tests');assert read('end-to-end-regression')['status']=='PASS'
assert all(not read('startup-failure-'+x)['serving'] for x in ['d1','d2'])
assert all(v['coverage']==1 for k,v in s['E3'].items() if k.startswith('B5-'))
assert all(s['E4'][b]['committedMeasuredTransactions']==60 for b in ['B0','B2','B3','B4','B5'])
neg=[x for x in admission if x['test'] in ['wrong-image','jvm-override','host-network','extra-container','image-update-validation','webhook-unavailable']];assert len(neg)==6 and all(x['exitCode']!=0 for x in neg)
def put(path,text):(ROOT/path).write_text(text)
bs=['B0','B2','B3','B4','B5'];lines=[]
for b in bs:
 m=s['E4'][b];lines.append(f"| {b} | {m['restoreMs']['mean']:.3f} ± {m['restoreMs']['sd']:.3f} | {m['podReadyMs']['mean']/1000:.3f} | {m['txMs']['p50']:.2f} / {m['txMs']['p95']:.2f} / {m['txMs']['p99']:.2f} | {m['tps']['mean']:.3f} ± {m['tps']['sd']:.3f} | {m['cpuCores']['mean']:.3f} | {m['containerMemoryBytes']['mean']/1048576:.1f} |")
table='\n'.join(lines);full=s['E4']['B5'];native=s['E4']['B2'];manual=s['E4']['B4'];when=datetime.datetime.now(datetime.timezone.utc).isoformat()
put('PROJECT_STATUS.md',f'''# ChannelGuard project status

**Overall verdict: PASS for the explicitly scoped experimental prototype.** Updated {when}.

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
''')
put('results/phase5_detail3_report.md',f'''# Phase 5 — PASS

Go TLS admission is live, not a local HTTP-only simulation. Mutating CREATE admission replaces the approved client's startup, D1/D2 environment, verification-key/policy references, read-only mounts, bundle-verifying init container and runtime security settings. Unknown JVM environment overrides survive mutation specifically so final validation rejects them. Validation also handles direct Pod image UPDATE and ephemeral-container subresources. Scope uses Kubernetes' exact namespace-name label; workload labels cannot opt out. failurePolicy is Fail; the controller lives outside that selected Namespace.

B4's correct template preserved 100% runtime-confirmed coverage during recreation, scale-out and rolling update. A new manually omitted protection startup command produced 1 unprotected serving Pod among 2 running target Pods (50% coverage). B5 automatically repaired the corresponding bare Pod request and reached 2/2 protected Pods with zero unprotected service. Initial/recreated/rolled/scaled B5 snapshots were likewise fully protected. All normal lifecycle transactions succeeded.

Negative admission cases: wrong image, additional JVM override, host networking, extra container, image UPDATE and webhook outage: **6/6 rejected**. During outage, an outside-project-namespace dry-run remained allowed. Both invalid D1 policy and invalid D2 public key produced startup exceptions before the service socket opened. The test restored trusted policy data and controller availability afterwards.

Raw: `evaluation/raw/coverage-*.json`, `admission-tests.json`, `automatic-pod-runtime.json`, `startup-failure-d1.json`, `startup-failure-d2.json`, recreation/transaction logs. Controller implementation: `channelguard/security-controller/main.go`; deployment: `scripts/deploy_controller.py`; exact protection specification: `policies/deployment/approved.json`. Five Go security-behavior tests passed in `results/controller-unit-tests.log`.

Coverage denominator is observed Running, non-terminating Pods in the target Namespace, not requested or rejected Pod objects. No zero-denominator 100% value is manufactured. Request rejections are counted separately, and normal successful deployments are retained as evidence. Annotation marks automatic mutation; protection counts additionally require the approved runtime's real D1 callback count, D2 result and ledger query.
''')
put('results/phase6_evaluation_report.md','''# Phase 6 — PASS

See `final_evaluation_report.md`, `evaluation_summary.json`, `evaluation/raw/`, and the seven generated figures with `performance_summary.csv`. Measurements are actual observations. Failed earlier harness requests are preserved in results logs and are not included in successful benchmark statistics. Final end-to-end regression passed after D1/D2/D3 implementation and measurement.
''')
put('results/final_implementation_report.md',f'''# Final implementation report

**PASS — real Kubernetes/Fabric ChannelGuard prototype.** {when}

## Implemented system

| Problem–Approach–Detail | Implemented component | Main files and functions |
|---|---|---|
| P1–A1–D1 | Context-specific native object filtering | `channelguard/deserialization-enforcer/src/lab/channelguard/Enforcer.java`: install, scoped, restore, boundedRead; reviewed `policies/deserialization/approved.json` |
| P2–A2–D2 | Signed artifact integrity and approval | `channelguard/integrity-verifier/src/lab/channelguard/Integrity.java`: canonical, verify, restore; `scripts/sign_artifacts.py`; manifest schema and separate trusted context |
| P3–A3–D3 | Namespace-scoped lifecycle protection | `channelguard/security-controller/main.go`: mutate, validate, handler; `scripts/deploy_controller.py`; runtime Main.serve |

The original Fabric SDK JAR and source are unchanged. The new application wraps its byte-array restoration API, adds startup gating, exposes readiness/asset/transaction/test-benchmark routes, and supplies a dedicated test identity. No javaagent or SDK patch is required. JEP 415's filter factory supplies the native check to the stream created inside HFClient. A ThreadLocal confines D1 to this synchronous restoration context and any pre-existing filter remains reject-dominantly merged.

The trusted preparation process initializes/serializes real A/B Channels. A fixed-schema sorted-key UTF-8 JSON manifest binds SHA-256 bytes, application, namespace, channel, organization, SDK version and exact revision; Ed25519 signs the complete canonical bytes. Runtime receives only the verification public key and an independently stored trusted context. D2 rejects malformed/ambiguous metadata, signature/hash/context/revision failures, forwards the same bounded byte array into D1+SDK, then checks the actual restored name. Org1MSP's test client identity is configured independently from artifact metadata.

D3 approves the digest-pinned Java base image and an archive SHA anchored in policy storage. Its init container verifies/extracts the local PV application bundle; the application mounts extracted code read-only. This is the concrete adaptation for missing Docker/image-build access. Local PVs persist artifact data and pin client replicas to master. No dynamic storage provisioner, ingress, cert-manager, Docker socket or global runtime configuration is installed. TLS webhook certificates, controller executable and policy reside in the project system namespace. No Pod needs Kubernetes API credentials.

Execution: trusted real artifact preparation → signing/policy preparation → Pod mutation → final validation → verified bundle init → D1 factory and policy initialization → D2 verification → scoped SDK restoration → restored-name check → channel initialize and real seed query → bind HTTP service → Ready. Socket creation occurs after successful security and ledger checks; readiness alone is not relied upon for enforcement.

Automated: exact Pod settings injection/validation, fail-closed admission, byte approval/restoration, startup gating, lifecycle scenarios, measurements/figures, result aggregation. Manual/trusted: class review, static signing approval/revision/key configuration, selecting the authorized context/node/local paths, and invoking explicit cleanup. Candidate class collection never automatically approves classes.

## Runtime and limits

Real Fabric 2.5.12 orderer + two organization peers, running Fabric CA 1.5.15, official Asset Transfer Basic logic with a small CCAAS server entry point, Legacy Java SDK 2.2.26 and Java 17. Full versions, image digests, source commit and hashes are in `version_manifest.json`; actual Pod image IDs and resources are in the saved startup/network state.

CA enrollment is not used; cryptogen creates dedicated test MSPs. Peer/orderer emptyDir ledgers do not survive their own replacement, while client artifacts do survive client replacement. External chaincode transport is plaintext inside namespace network isolation; peer/orderer TLS is enabled. This is a single-orderer experimental topology, not a production/high-availability network. D3 protects the configured Namespace's admission events and does not retrofit arbitrary older Pods; baseline clients were retired before activation.

The allowlist is manually reviewed for three observed normal configurations and does not enforce all object invariants or String content. D2 is static approval, without distributed signing, key rotation, expiry or rollback history beyond exact approved revision. Admin/kernel/JVM compromise and arbitrary gadget/RCE execution are excluded. Policy/bundle/key storage and the approved application are trusted. Native filtering and artifact signing are existing mechanisms; the integration is the contribution claimed here.

Code and validation inventory: `client/src/`, `channelguard/`, `environment/fabric/chaincode/`, `environment/kubernetes/`, `policies/`, `scripts/`, 11 Java unit tests, 5 Go tests, live E1–E4 data and final regression. The final source/file hashes are saved separately for review.
''')
put('results/final_evaluation_report.md',f'''# Final evaluation report

**PASS within the explicit prototype scope.** All plotted results originate in preserved raw observations. {when}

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
{table}

B5 versus B0 observed mean restoration change: **{full['overheadPct']['restoreMs']:.2f}%**; mean transfer latency change: **{full['overheadPct']['txMs']:.2f}%**; throughput reduction: **{full['throughputReductionPct']:.2f}%**; Pod Ready change: **{full['overheadPct']['podReadyMs']:.2f}%**. Negative values indicate a lower measured value, not proof of a protective speedup. Shared-cluster scheduling, JIT and CPU quota throttling produce visible outliers; these three-run observations are not statistical evidence of equivalence or a universal overhead bound.

B5 mean Ed25519 verify-only time: {full['signatureOnlyMs']['mean']:.3f} ms; complete manifest/hash/context verification: {full['manifestVerifyMs']['mean']:.3f} ms; cumulative D1 callback time per restoration: {full['filterCallbackMs']['mean']:.3f} ms. The verify-only microbenchmark is also run diagnostically in B0/B2, where D2 is not active in the restoration path. Callback time includes policy-check/audit instrumentation and is not computed by subtracting two noisy end-to-end means.

Admission API dry-run roundtrip includes kubectl/process/API overhead: baseline mean {s['admission']['baselineApiMs']['mean']:.3f} ms, protected mean {s['admission']['protectedApiMs']['mean']:.3f} ms (30 each, after 5 warm-ups). Controller mutate/validate handler distributions are separately in `evaluation_summary.json`; those exclude transport/TLS overhead. Application-only startup and deployment-wall durations are retained alongside Pod Ready measurements; deployment wall may include old-Pod termination grace time.

## Evidence, failures and reproduction

Raw: `evaluation/raw/e1-*.json`, `e2.json`, `coverage-*.json`, `admission-*.json`, `startup-failure-*.json`, `benchmark-B*-*.json`, `startup-*.json`, `end-to-end-regression.json`. The measured signed artifact set and verification key are backed up to `evaluation/raw/measured-artifacts/` before final artifact regeneration. Phase 1/transaction/filter/controller logs remain under `results/` and E1 baseline logs under `evaluation/E1_deserialization/baseline/`.

Figures E1–E7 are PNG and SVG under `evaluation/figures/`, produced exclusively by `scripts/generate_figures.py`; `performance_summary.csv` contains their aggregate inputs and raw JSON arrays remain available. `results/evaluation_summary.json` is the full machine-readable summary. Full pipeline and live regression commands are documented in `README.md`.

Resolved failures remain visible: initial missing Orderer capability and partially created project ledger, absent SDK helper at compile time, a malformed-signature unit-test exception path, initial deployment bundle/policy timing failures, and two failed API-proxy benchmark attempts. The latter returned 503 while direct loopback HTTP requests succeeded; the final harness uses loopback curl and internal JVM timers. Abandoned diagnostic requests are not benchmark samples. Native Python venv lacked ensurepip, so pinned plotting dependencies were installed only into this project's venv using an official PyPI wheel.

Final regression regenerated/signed real artifacts, redeployed the protected client, executed real operations, checked a benign unauthorized object, and created an actual omitted-config Pod that D3 repaired. No full teardown/rebuild of the shared cluster is performed. The complete experiment remains reproducible with the preserved project setup scripts, fixed software/images and explicit fresh-project cleanup procedure. Small sample sizes, sequential workload, local-node storage, static policy/keys, experimental chaincode transport and trusted-admin assumptions limit generalization.
''')
slides=[
('Background',['Legacy Fabric clients persist serialized Channel configuration.','The prototype keeps real Fabric ledger transactions.'],'docs/architecture.md'),
('Motivating Example',['CVE-2026-41586 affects legacy Java SDK versions through 2.2.26.','Verified source and benign runtime observations; no RCE experiment.'],'docs/motivating_example.md'),
('Problem 1: Unsafe Channel Deserialization',['readObject executes before the final Channel cast.','A data-only fixture reaches a baseline ClassCastException.'],'evaluation/figures/E1_deserialization.png'),
('Problem 2: Untrusted Channel State',['Correct object types do not establish application approval.','D1 alone restores Channel B and reads its independent ledger.'],'evaluation/figures/E2_integrity.png'),
('Problem 3: Lifecycle Configuration Omissions',['Correct manual templates retain protection across normal lifecycle changes.','A newly omitted startup configuration creates one unprotected serving Pod.'],'evaluation/figures/E3_lifecycle.png'),
('Scope and Threat Model',['Isolated project namespaces, static test identities and trusted policy storage.','Host/admin/consensus compromise and exploit-chain execution are excluded.'],'docs/threat_model.md'),
('Approach 1: Context-Aware Filtering',['Use Java 17 filter factories around the unchanged synchronous SDK API.','Review an explicit 25-class allowlist and graph/input bounds.'],'docs/architecture.md'),
('Approach 2: Verified Channel Restoration',['Sign a canonical manifest with Ed25519 and bind SHA-256 artifact bytes.','Compare independent trusted context and exact approved revision.'],'docs/architecture.md'),
('Approach 3: Lifecycle-Aware Enforcement',['Mutate and validate real Pod admission in one exact namespace.','Initialize D1/D2 before binding the service socket.'],'docs/architecture.md'),
('Overall Architecture',['Trusted preparation → signed artifact → admission → guarded startup.','Legacy SDK communicates with real TLS peers and ordering service.'],'docs/architecture.md'),
('Detail 1: Deserialization Enforcer',['187 native callbacks per normal two-peer artifact.','Fixture, depth, references, array length and total input bounds reject.'],'evaluation/figures/E1_deserialization.png'),
('Detail 2: Integrity Verifier',['Forward the exact verified in-memory byte array.','Check restored Channel identity after deserialization; reject 9/9 negative cases.'],'evaluation/figures/E2_integrity.png'),
('Detail 3: Kubernetes Controller',['Digest-pinned base image plus hash-verified read-only application bundle.','6/6 deliberate admission negatives reject; failed protection startup never serves.'],'evaluation/figures/E3_lifecycle.png'),
('Experimental Environment',['Fabric 2.5.12, Java SDK 2.2.26, Java 17, Kubernetes 1.32.2.','Two organizations, two channels, real Asset Transfer Basic chaincode.'],'results/version_manifest.json'),
('Evaluation 1: Object Policy Enforcement',['B0/B1: 0/1 native fixture filter rejections; B2: 1/1.','Normal restoration: 2/2 in each group; no RCE-blocking-rate claim.'],'evaluation/figures/E1_deserialization.png'),
('Evaluation 2: Channel Approval',['B0/B2 restore 9/9 negative cases; B3/B4 restore 0/9.','Approved restoration succeeds and expected ledger agreement is preserved.'],'evaluation/figures/E2_integrity.png'),
('Evaluation 3: Lifecycle Coverage',['B4 normal lifecycle coverage: 100%; omission scenario: 50%.','B5 coverage: 100% across five snapshots; zero unprotected serving Pods.'],'evaluation/figures/E3_lifecycle.png'),
('Performance Evaluation',[f'B5 transfer p50/p95/p99: {full["txMs"]["p50"]:.2f}/{full["txMs"]["p95"]:.2f}/{full["txMs"]["p99"]:.2f} ms.',f'B5 sequential workload TPS: {full["tps"]["mean"]:.3f}; three runs, 60 measured transfers/config.','Report mean/SD, warm-up separation and shared-cluster limits.'],'evaluation/figures/E4_restoration.png; E5_startup.png; E6_transactions.png; E7_resources.png'),
('Related Work',['DeseriGuard synthesizes semantic policies; native filtering supplies enforcement primitives.','FLASH mines gadget chains; in-toto verifies supply-chain provenance.','ChannelGuard integrates reviewed filtering, state approval and lifecycle enforcement.'],'docs/related_work.md'),
('Conclusion',['Real legacy SDK transactions remain functional under D1+D2+D3.','Final live regression passed; all measurements and implementation are preserved.','Prototype scope: manual class review, static keys/revisions, local storage and small sequential workload.'],'results/final_evaluation_report.md')]
text='# Presentation summary\n\nEnglish titles and bullets; all numbers below are actual project observations. No generated PPT is claimed.\n'
for i,(title,bullets,figure) in enumerate(slides,1):text+=f'\n## {i}. {title}\n\n'+''.join('- '+b+'\n' for b in bullets)+f'\nFigure/evidence placement: `{figure}`.\n'
put('docs/presentation_summary.md',text)
print('Wrote final phase/status/implementation/evaluation/presentation reports from verified data.')
