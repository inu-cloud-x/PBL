# Strengthened security evaluation

Run `20261129T054652Z`; generated 2026-11-29T07:24:23.152893+00:00. These are new observations, separate from the original evaluation.

E1/E2 are explicit module tests in separate evaluation JVMs, using the frozen classes through trusted administrator exec. B5 uses the already protected admitted Pod, whose original approved service remains active. Test-specific signed inputs and expected-policy instances cover B approval and revision 2 without changing the production service's A/revision-1 policy. These results do not imply that D3 automatically authorizes every test context or mediates trusted administrator exec. Actual admission, canonical startup and service integration are separately exercised in E3/E4/E5.

## E1: object policy and legitimate configurations

25 distinct benign inputs consist of 20 distinct data-model classes, 4 nested approved-container graphs with unapproved children, and 1 concrete String special case. Each runs three times under B0/B1/B2. Repeats are not counted as distinct types. Corrupt/truncated streams are separate format tests. B4/B5 run normal integrated restorations; D2-denied inputs are never credited to D1.

B0/B1 each show 0/75 native rejections and 75 post-read type errors. Frozen B2 shows 72/75 native rejections and 3 post-read type errors: 24/25 input families are filtered, while the concrete String family invokes no native callback. All 25 unauthorized input families return no Channel. This is not an RCE blocking rate. The observed String behavior matches the [Java 17 ObjectInputStream contract](https://docs.oracle.com/en/java/javase/17/docs/api/java.base/java/io/ObjectInputStream.html).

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
