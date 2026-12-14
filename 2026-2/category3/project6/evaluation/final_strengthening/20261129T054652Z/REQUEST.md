# ChannelGuard — Final Evaluation Strengthening and Prototype Finalization

## 0. Objective

현재 ChannelGuard 프로젝트는 Phase 0~6의 구현 및 평가를 완료했으며, 명시적으로 정의된 실험용 Prototype Scope 내에서 전체 PASS 판정을 받았다.

이번 작업의 목적은 새로운 프레임워크를 설계하거나 기존 구현 범위를 확장하는 것이 아니다.

기존 ChannelGuard의 Problem Statements, Approaches, System Details 및 Architecture를 유지하면서, 실제 평가 결과의 다양성, 재현성, 신뢰성 및 발표 적합성을 높이는 **Final Evaluation Strengthening**을 수행한다.

최종적으로 구현과 평가 결과를 동결하고, 프로젝트 발표에 사용할 수 있는 완성된 결과물과 문서를 확보한다.

---

## 1. Current Verified Results

기존 구현 보고서와 평가 보고서에 기록된 결과는 다음과 같다.

### Implementation

- 실제 Kubernetes 1.32.2 환경
- 기존 2-node Kubernetes Cluster
- Hyperledger Fabric 2.5.12
- Fabric CA 1.5.15
- Fabric Java SDK 2.2.26
- Java 17
- Go 기반 Kubernetes Security Controller
- 두 개의 독립적인 Fabric Channel
- 실제 Asset Transfer Basic Chaincode
- 기존 SDK Source 및 JAR 수정 없음
- D1, D2, D3 실제 구현 및 통합 실행 완료

### Existing Evaluation

| Evaluation | Existing Result |
|---|---|
| E1 | 비인가 테스트 객체 1/1 차단, 정상 Channel 2/2 복원 |
| E1 | 25개 승인 클래스 및 정상 Channel당 187회 Filter Callback |
| E2 | D1만 적용하면 비인가 Channel Artifact 9/9 복원 |
| E2 | D2 적용 이후 비인가 Channel Artifact 0/9 복원 |
| E3 | 수동 설정 누락 상황에서 Protection Coverage 50% |
| E3 | Full ChannelGuard Protection Coverage 100% |
| E3 | 비정상 Admission 요청 6/6 거부 |
| E3 | 정상 Admission Dry-run 30/30 성공 |
| E4 | 15회의 독립 Pod/JVM 실행 |
| E4 | 300개의 실제 Committed Transaction |
| E4 | 300개의 실제 Ledger Query |
| E4 | 450회의 Channel Restoration |
| E4 | 평균 Restoration Latency 5.532 → 17.186 ms |
| E4 | 평균 Transaction Latency 255.222 → 254.106 ms |
| E4 | Throughput 3.704 → 3.692 TPS |
| E4 | Pod Ready Time 12.667 → 12.667 s |

위 값은 기존 보고서에 기록된 결과이며, 이번 평가에서는 기존 결과를 변경하거나 덮어쓰지 않는다.

기존 결과와 신규 결과를 독립적으로 보존하고, 측정 조건이 다른 경우 직접적인 개선 수치로 해석하지 않는다.

---

## 2. Preserve Existing Research Structure

다음 구조는 변경하지 않는다.

| Problem Statement | Approach | System Detail |
|---|---|---|
| P1. Unsafe Channel Deserialization | A1. Context-aware Deserialization Protection | D1. Channel Deserialization Enforcer |
| P2. Untrusted Channel State Restoration | A2. Verified Channel State Restoration | D2. Channel Integrity Verifier |
| P3. Inconsistent Protection across Pod Lifecycles | A3. Lifecycle-aware Security Enforcement | D3. Kubernetes Security Controller |

Motivating Example은 CVE-2026-41586으로 유지한다.

P2와 P3은 별도의 신규 CVE가 아니라, 블록체인 클라이언트의 안전한 복원과 Kubernetes 환경의 일관된 보호를 위해 정의한 독립적인 문제이다.

기존 SDK를 수정하지 않았다는 사실과 Client Application에 Wrapper 및 보호 기능을 연동했다는 사실을 구분한다.

이번 평가 보강 과정에서 다음 작업은 수행하지 않는다.

- 새로운 Approach 추가
- 기존 Architecture의 불필요한 재설계
- 범용 역직렬화 방어 프레임워크로의 범위 확대
- 다른 블록체인 플랫폼 지원
- 복잡한 자동 정적 분석 기능 추가
- 운영 환경 수준의 분산 서명 및 키 관리 시스템 추가

실제 평가 중 구현상 결함이 확인된다면 필요한 최소한의 수정만 수행하고, 변경 이유와 영향을 기록한다.

---

## 3. Execution Scope and Safety Constraints

모든 작업은 기존 프로젝트 전용 Kubernetes 실험 환경 및 테스트 Namespace에서 수행한다.

기존 서버에서 실행 중인 다른 프로젝트와 서비스는 변경하지 않는다.

- 공개 블록체인 네트워크에 연결하지 않는다.
- 기존 프로젝트의 파일, Volume 및 Kubernetes Resource를 임의로 삭제하지 않는다.
- 평가에는 프로젝트 전용 테스트 Identity와 테스트 데이터를 사용한다.
- Java 객체 검증에는 부작용이 없는 일반 Serializable Test Fixture를 사용한다.
- 테스트 객체는 단순한 데이터 필드와 객체 그래프만 포함한다.
- 역직렬화 Hook, 공격용 Gadget Chain, 실행 가능한 Payload 또는 임의 코드 실행 기능을 구현하거나 실행하지 않는다.
- 객체 그래프 및 입력 크기 테스트는 제한된 자원 예산 내에서 수행한다.
- 실제 SDK API, JVM Filter Decision, Exception 및 안전한 계측 로그를 이용하여 보호 기능을 검증한다.
- Kubernetes 정책 검증에는 프로젝트 전용 Namespace에서 통제된 테스트 Manifest와 정상적인 Admission 요청을 사용한다.
- 공유 Cluster에 영향을 줄 수 있는 과도한 부하 또는 시스템 전체 설정 변경을 수행하지 않는다.

이번 작업은 실제 CVE의 문서화된 근본 원인을 기반으로 방어 기능을 검증하는 프로젝트이다.

무해한 테스트 객체에 대한 차단 결과를 실제 RCE 차단율 또는 모든 역직렬화 취약점에 대한 방어 성공률로 표현하지 않는다.

---

# Phase 7. Preflight and Baseline Preservation

## 7.1. Existing Implementation Audit

작업을 시작하기 전에 다음 파일과 실제 구현을 확인한다.

- `PROJECT_STATUS.md`
- `results/final_implementation_report.md`
- `results/final_evaluation_report.md`
- `results/evaluation_summary.json`
- `version_manifest.json`
- `channelguard/deserialization-enforcer/`
- `channelguard/integrity-verifier/`
- `channelguard/security-controller/`
- `client/src/`
- `policies/`
- `evaluation/raw/`
- `evaluation/figures/`
- `scripts/`

실제 파일 경로가 다르다면 현재 프로젝트 구조를 확인하여 대응되는 파일을 사용한다.

기존 보고서의 주장과 실제 구현 및 Raw Data가 일치하는지 확인한다.

특히 다음을 확인한다.

1. D1이 실제 SDK 내부 ObjectInputStream에 적용되는지
2. D2가 검증된 동일한 Byte Array를 SDK에 전달하는지
3. D3의 자동 주입 및 검증이 실제 Kubernetes Admission 과정에서 수행되는지
4. 보호 기능 초기화 실패 시 서비스가 시작되지 않는지
5. 실제 Fabric Ledger를 이용한 Transaction 결과가 존재하는지
6. 기존 평가 그래프를 Raw Data로부터 다시 생성할 수 있는지

## 7.2. Implementation Freeze

현재 구현 상태를 Baseline으로 동결한다.

Git Commit 또는 파일 Hash Manifest를 생성하고 다음을 기록한다.

- Source Code Hash
- SDK JAR Hash
- Policy Hash
- Application Bundle Hash
- Controller Binary Hash
- Container Image Digest
- Dependency Versions
- Existing Evaluation Result Hash

기존 결과 파일은 덮어쓰지 않는다.

신규 평가 결과는 다음과 같은 독립 디렉터리에 저장한다.

```text
evaluation/final_strengthening/<run_id>/
├── preflight/
├── implementation_manifest/
├── E1_deserialization/
├── E2_channel_integrity/
├── E3_deployment/
├── E4_performance/
├── E5_functional_regression/
├── related_work/
├── raw/
├── figures/
├── tables/
└── reports/
```

기존 구현을 수정해야 한다면 수정 전후 Hash와 변경 내용을 별도로 기록한다.

## 7.3. Resource Preflight

다음 항목을 확인한다.

- Available Disk Space
- Available Memory
- CPU Availability
- Kubernetes Node Status
- Existing Workload Status
- Fabric Network Health
- Channel A/B Ledger Availability
- Project Namespace 및 PV 상태
- 기존 다른 프로젝트에 대한 영향 가능성

현재 Cluster는 공유 환경이므로 무리한 대규모 병렬 실험을 수행하지 않는다.

실험 중 자원 부족이 발생하면 안전하게 중단하고 실제 완료한 범위를 기록한다.

### Acceptance Criteria

- 기존 구현 및 평가 결과 보존
- 신규 평가 디렉터리 생성
- 실제 구현 상태 확인
- 기존 Fabric Network 정상 동작 확인
- 실행 가능한 평가 계획 확정

---

# Phase 8. E1 — Deserialization Protection Strengthening

## Research Question

Can ChannelGuard enforce context-specific object deserialization policies while preserving legitimate blockchain client behavior?

## 8.1. Baselines

다음 비교군을 유지한다.

| Baseline | Description |
|---|---|
| B0 | Original Fabric Java SDK |
| B1 | Native Kubernetes Security Restrictions |
| B2 | ChannelGuard D1 Only |
| B4 | ChannelGuard D1 + D2 |
| B5 | Full ChannelGuard |

객체 유형 검증에 대한 D1의 독립적인 효과는 B0, B1, B2를 중심으로 평가한다.

B4와 B5에서는 정상 복원 및 통합 동작을 검증한다.

D2가 먼저 입력을 거부한 결과를 D1이 객체를 차단한 결과로 집계하지 않는다.

## 8.2. Expand Benign Object Test Corpus

기존 E1은 하나의 비인가 테스트 객체를 중심으로 평가했으므로, 다양한 무해한 객체 유형과 그래프 구성을 추가한다.

테스트 유형은 다음과 같이 구성한다.

| Category | Description |
|---|---|
| T1 | 승인된 정상 Channel 객체 |
| T2 | 승인 목록에 포함되지 않은 일반 데이터 객체 |
| T3 | 다른 데이터 모델을 표현하는 Serializable 객체 |
| T4 | 정상적인 Collection 또는 Array를 포함한 테스트 객체 |
| T5 | 승인되지 않은 클래스가 포함된 단순 객체 그래프 |
| T6 | 설정된 Object Depth 경계값 테스트 |
| T7 | 설정된 Reference Count 경계값 테스트 |
| T8 | 설정된 Array Length 경계값 테스트 |
| T9 | 설정된 Input Size 경계값 테스트 |
| T10 | 잘못된 형식의 직렬화 데이터에 대한 정상 오류 처리 |

각 테스트 객체는 부작용이 없는 데이터 객체만 사용한다.

T6~T9는 각 정책의 허용 경계와 거부 경계를 검증하는 소규모 테스트로 구성한다.

형식이 잘못된 데이터에 대한 일반 오류 처리는 객체 정책 차단 결과와 구분한다.

### Target

- 서로 다른 비인가 객체 정책 테스트: 최소 20개 목표
- 객체 그래프 및 입력 경계 테스트: 최소 12개 목표
- 각 테스트의 반복 실행: 최소 3회
- 실제 SDK 경로 및 JVM Filter Decision 확인

동일한 테스트 객체를 반복 실행한 횟수를 독립적인 객체 유형의 개수로 집계하지 않는다.

테스트 Corpus가 목표에 미달한다면 실제 구성 가능한 독립 테스트 수와 제한 이유를 기록한다.

단순히 테스트 개수를 늘리기 위해 동일한 유형의 데이터를 중복 생성하지 않는다.

## 8.3. Expand Normal Channel Configurations

현재 승인된 클래스 25개를 기준으로 정상 Channel 복원에 대한 호환성을 평가한다.

실제로 구성 가능한 다음 사례를 검토한다.

- Channel A
- Channel B
- Single-peer Channel Configuration
- Multi-peer Channel Configuration
- 서로 다른 정상 Peer Role Configuration
- 서로 다른 정상 Peer/Orderer Connection Properties

실제로 지원되고 유효한 정상 Fabric 설정만 사용한다.

최소 6개의 구별 가능한 정상 Channel 구성 확보를 목표로 한다.

기존 정책 생성에 사용한 구성과 신규 검증 전용 구성을 구분한다.

신규 정상 구성에서 기존 Allowlist가 정상 객체를 거부한다면 해당 결과를 숨기지 않는다.

정책을 수정할 필요가 있다면 다음을 분리하여 보고한다.

- 기존 동결 정책의 결과
- 정상 호환성 문제의 원인
- 검토 후 수정된 정책의 결과
- 수정된 정책에 대한 별도 검증 결과

실행 중 관찰된 클래스를 자동으로 승인하지 않는다.

## 8.4. Evaluation Metrics

다음 지표를 측정한다.

- Distinct Test Fixture Count
- Unauthorized Object Policy Rejection Rate
- Authorized Channel Restoration Success Rate
- Observed False Rejection Rate
- Native Filter Invocation Count
- Rejection Reason Distribution
- Graph Boundary Enforcement Results
- Normal Transaction Success Rate

각 테스트에 대해 다음 정보를 Raw Data에 기록한다.

- Test ID
- Fixture Category
- Expected Outcome
- Actual Outcome
- Actual SDK Invocation
- Filter Invocation 여부
- Filter Decision
- Exception Type
- Restoration Result
- Transaction Result
- Repeat ID

SDK의 후속 Type Casting 오류, 직렬화 형식 오류, D1에 의한 정책 거부를 별도로 집계한다.

## 8.5. Required Figures

- Figure E1-1. Unauthorized Object Policy Enforcement by Configuration
- Figure E1-2. Authorized Channel Restoration across Configurations
- Figure E1-3. Object Graph Boundary Enforcement

모든 그래프는 실제 Raw Data에서 생성한다.

### Acceptance Criteria

- 기존 단일 객체 검증보다 다양한 독립 테스트 Corpus 확보
- 실제 SDK에서 D1 정책 집행 확인
- 정상 Channel 복원 및 실제 Transaction 유지
- 기존 정책의 정상 호환성 범위 확인
- 테스트 유형별 결과와 실패 원인 보존
- 실제 RCE 차단율과 명확히 구분된 결과 작성

---

# Phase 9. E2 — Channel State Integrity Strengthening

## Research Question

Can ChannelGuard ensure that blockchain clients restore only authorized channel states, even when the serialized objects themselves have permitted types?

## 9.1. Baselines

- B0: Original SDK
- B2: Deserialization Protection Only
- B3: Integrity Protection Only
- B4: Manual D1 + D2
- B5: Full ChannelGuard

기존 E2의 9개 Negative Case를 유지하고 반복적으로 검증한다.

## 9.2. Test Cases

| Category | Verification Target |
|---|---|
| C1 | 승인된 Channel Artifact |
| C2 | 현재 Application에 승인되지 않은 정상 Channel |
| C3 | Artifact Hash 불일치 |
| C4 | 유효하지 않은 Signature |
| C5 | 승인되지 않은 Revision |
| C6 | Application Context 불일치 |
| C7 | Namespace Context 불일치 |
| C8 | Manifest와 실제 Channel Identity 불일치 |
| C9 | 승인된 형식과 일치하지 않는 Manifest |
| C10 | 지원하지 않는 추가 Metadata Field |

기존 구현 및 Test Corpus의 실제 분류를 먼저 확인하고 중복되는 테스트는 통합한다.

추가적으로 가능한 경우 다음을 검증한다.

- 이전에 승인되었지만 현재 Revision 정책에는 해당하지 않는 정상 Artifact
- 정상적으로 승인된 새로운 Revision으로의 정책 업데이트
- Channel A와 Channel B에 대한 독립적인 정상 승인 정책

현재 D2는 정적인 승인 및 Revision 정책을 사용하는 시스템이므로, 분산 키 관리나 완전한 Rollback Protection을 제공한다고 주장하지 않는다.

각 주요 사례는 최소 5회 반복을 목표로 한다.

## 9.3. Real Ledger Verification

이 평가의 핵심은 단순한 Manifest 검증 성공 및 실패가 아니다.

실제 Fabric Ledger를 이용하여 다음을 확인한다.

1. Channel A와 Channel B는 서로 독립적인 정상 Blockchain Channel이다.
2. 테스트 Identity는 두 Channel에 정상적인 접근 권한을 갖는다.
3. D1만 적용한 경우 객체 유형이 허용되더라도 잘못된 Application Context의 Channel이 복원될 수 있다.
4. D2 적용 이후 승인되지 않은 Channel 상태는 복원이 완료되지 않는다.
5. 승인된 Channel에서는 실제 Query 및 Transaction이 정상적으로 수행된다.

실험에서는 Channel별로 구분 가능한 정상 테스트 자산을 사용한다.

비인가 Channel 복원 여부와 실제 Ledger 접근 여부를 분리하여 기록한다.

Manifest 검증 단계에서 거부한 사례와 실제 객체 복원 이후 Channel Identity 검증에서 거부한 사례도 구분한다.

## 9.4. Lightweight Alternative Comparison

가능한 경우 다음과 같은 단순 보호 방식과 비교한다.

- Channel Name Check Only
- Artifact Hash Pinning Only
- Full ChannelGuard Integrity Verification

단순 Channel Name Check는 안전한 객체 처리 자체를 제공하지 않는다.

정적으로 관리하는 Hash Pinning은 특정 Artifact의 정확한 바이트 무결성을 보장할 수 있으므로, D2가 모든 상황에서 Hash Pinning보다 우수하다고 가정하지 않는다.

비교 목적은 다음 기능의 차이를 명확히 설명하는 것이다.

- Artifact Authenticity
- Artifact Integrity
- Application Context Binding
- Revision Approval
- 실제 복원된 Channel Identity 확인

이 비교는 기존 핵심 구현을 변경하지 않는 별도 경량 실험으로 수행한다. 구현 비용이 과도하다면 기능 비교표와 정확한 한계 분석으로 대체하고 실제 측정 여부를 구분한다.

## 9.5. Metrics and Figures

측정 지표:

- Unauthorized Restoration Rate
- Authorized Restoration Success Rate
- Expected Channel Agreement
- Expected Ledger State Agreement
- Rejection Stage Distribution
- Normal Transaction Success Rate

필수 그림:

- Figure E2-1. Channel State Verification across Baselines
- Figure E2-2. Expected and Actual Ledger Access Results

### Acceptance Criteria

- D1만으로 P2를 해결할 수 없다는 기존 결과의 반복 확인
- D2의 Artifact 및 Context 검증 동작 확인
- 실제 Ledger 조회 및 정상 Transaction 검증
- 승인 정책과 Fabric 자체 접근 권한의 차이 명확화
- 기존 결과와 신규 결과 간 일관성 확인

---

# Phase 10. E3 — Kubernetes Lifecycle Protection Strengthening

## Research Question

Can ChannelGuard consistently enforce the required protection across dynamic Kubernetes workload lifecycles?

## 10.1. Baselines

- B4: Manually Configured D1 and D2
- B5: Full ChannelGuard with Automatic Deployment Enforcement

두 비교군은 가능한 한 동일한 Client Application, SDK, Channel Artifact, Runtime Protection Policy 및 Resource Configuration을 사용한다.

정상적으로 설정된 수동 Deployment도 Pod 재생성, 확장 및 Rolling Update 이후 보호 기능을 유지할 수 있다는 사실을 반영한다.

## 10.2. Lifecycle Test Scenarios

다음 시나리오를 반복적으로 검증한다.

| Scenario | Description |
|---|---|
| L1 | Initial Deployment |
| L2 | Pod Recreation |
| L3 | Scale-out |
| L4 | Scale-in |
| L5 | Rolling Update |
| L6 | Protection Configuration Omission |
| L7 | Protection Initialization Failure |
| L8 | Controller Unavailability within Project Scope |
| L9 | Controller Recovery |

설정 누락 사례는 B4와 B5에 동일한 의도를 가진 테스트 설정을 적용하고 결과를 비교한다.

각 Lifecycle Scenario는 최소 5회 반복을 목표로 한다.

모든 반복 실행에서는 기존 프로젝트의 자원 예산을 준수한다.

## 10.3. Runtime Protection Verification

Pod Manifest에 보안 설정이 존재한다는 사실만으로 보호 기능이 활성화되었다고 판정하지 않는다.

가능한 범위에서 각 Pod에 대해 다음을 확인한다.

- D1 Initialization Result
- D2 Initialization Result
- Policy Identity
- Approved Artifact Verification
- Expected Channel Identity
- Actual Service Readiness
- Real Ledger Query or Transaction Result

Pod의 실행 상태, 서비스 제공 상태 및 보호 상태를 별도로 기록한다.

Lifecycle 이벤트 전후 Snapshot뿐만 아니라 가능한 범위에서 Pod Event, Startup Log, Ready Transition 및 서비스 제공 상태를 연속적으로 기록한다.

관찰 간격 때문에 확인할 수 없는 순간이 있다면 전체 실행 시간에 대한 완전한 연속 보호를 주장하지 않는다.

## 10.4. Admission and Availability Verification

다음 사항을 확인한다.

- 정상적인 Pod는 허용된다.
- 보호 설정이 누락된 정상 배포는 자동 보완되거나 명확하게 거부된다.
- 필수 보호 정책을 만족하지 않는 요청은 거부된다.
- D1 또는 D2 초기화 실패 시 Client Service는 시작되지 않는다.
- Webhook의 장애는 프로젝트 범위 내에서 Fail-closed로 처리된다.
- 프로젝트 외부 Namespace의 정상적인 요청에는 영향이 없다.
- Controller 복구 이후 정상 Client 배포가 가능하다.

기존에 검증한 Admission Negative Case를 재사용하고 실제 API 응답과 결과를 보존한다.

Fail-closed 정책이 새로운 Pod의 생성 및 서비스 복구를 지연시킬 수 있다는 점도 기록한다.

## 10.5. Metrics

다음 지표를 측정한다.

- Protection Coverage
- Automatic Protection Coverage
- Unprotected Running Pod Count
- Unprotected Service-serving Pod Count
- Normal Deployment Success Rate
- Non-compliant Admission Rejection Rate
- Lifecycle Recovery Time
- Controller Recovery Time

Protection Coverage의 분모와 분자를 명확히 유지한다.

Protection Coverage = Protected Running Target Pods / All Running Target Pods × 100

실행 중인 대상 Pod가 없는 경우 Coverage는 N/A로 기록한다.

Admission에서 거부된 Pod는 별도로 집계한다.

정상 배포까지 모두 거부하여 Protection Coverage를 높인 결과는 성공으로 인정하지 않는다.

## 10.6. Required Figures

- Figure E3-1. Protection Coverage across Lifecycle Scenarios
- Figure E3-2. Automatically Protected and Unprotected Serving Pods
- Figure E3-3. Lifecycle Recovery and Normal Deployment Success

### Acceptance Criteria

- B4/B5에 대한 반복 Lifecycle 결과 확보
- 보호 설정 누락에 대한 D3의 효과 확인
- 실제 보호 기능 활성화 여부 검증
- 보호되지 않은 서비스 제공 여부 기록
- 정상 배포 및 정상 Blockchain Transaction 유지
- Controller 장애 및 복구 결과 기록

---

# Phase 11. E4 — Performance Evaluation Strengthening

## Research Question

What performance overhead does ChannelGuard introduce during channel restoration, Kubernetes deployment, and normal blockchain transactions?

이번 단계는 Final Evaluation Strengthening의 핵심이다.

기존 평가에서는 각 Configuration별 독립 Pod/JVM 실행이 3회뿐이었으며, 순차적인 Transaction Workload만 사용하였다.

반복 횟수를 확대하고 가능한 경우 동시 요청 Workload를 추가한다.

## 11.1. Baseline Configurations

| Configuration | D1 | D2 | D3 |
|---|---|---|---|
| B0 | No | No | No |
| B2 | Yes | No | No |
| B3 | No | Yes | No |
| B4 | Yes | Yes | No |
| B5 | Yes | Yes | Yes |

성능 평가에서는 가능한 한 동일한 환경을 유지한다.

- 동일한 Fabric Network
- 동일한 Chaincode
- 동일한 SDK
- 동일한 Client Application Bundle
- 동일한 Client Identity
- 동일한 Resource Limits
- 동일한 Node Placement
- 동일한 Native Kubernetes Security Settings
- 동일한 Workload 및 Artifact

기존 실험에서 사용한 Resource Limit인 1 CPU 및 512 MiB를 우선 유지한다.

변경이 필요하다면 기존 실험과 구분하여 기록한다.

## 11.2. Independent Repeated Measurements

다음 반복 횟수를 목표로 한다.

| Measurement | Target |
|---|---|
| Independent Pod/JVM Runs | Configuration별 10회 이상 |
| Warm-up Restorations | Run별 최소 10회 |
| Measured Restorations | Run별 최소 50회 |
| Measured Committed Transfers | Run별 최소 50회 |
| Measured Ledger Queries | Run별 최소 50회 |
| Admission API Measurements | Configuration별 최소 100회 |

목표를 모두 달성할 경우 다음 표본을 확보할 수 있다.

- 50회 이상의 독립 Pod/JVM 실행
- 2,500회 이상의 Channel Restoration
- 2,500개 이상의 Committed Transaction
- 2,500개 이상의 Ledger Query

이는 목표치이며 실제 수행하지 않은 결과를 기록하지 않는다.

공유 Cluster의 자원 및 실행 여건상 모든 Configuration을 동일하게 확대하기 어렵다면 다음 우선순위를 따른다.

1. B0와 B5의 독립 실행을 각각 10회 이상 확보
2. B2, B3, B4의 독립 실행을 확대
3. 동시 Workload 평가 수행
4. 추가 Microbenchmark 수행

반복 횟수를 줄인 경우 반드시 이유를 기록한다.

## 11.3. Measurement Methodology

기존 평가의 주요 한계였던 System Load 및 실행 순서 영향을 줄인다.

- Warm-up과 Measured Run을 분리한다.
- 가능한 한 Configuration 실행 순서를 무작위화하거나 교차 실행한다.
- 독립 Pod/JVM 실행 단위를 명확하게 구분한다.
- CPU Throttling 및 Node Load를 기록한다.
- 동시에 실행되는 다른 프로젝트의 상태를 확인한다.
- 각 Run의 전체 Raw Measurement Array를 저장한다.
- Outlier를 임의로 제거하지 않는다.
- 제외된 측정값이 있다면 사유와 제외 전후 결과를 모두 보존한다.

B5의 Admission 설정 특성 때문에 완전한 무작위화가 어렵다면, B0/B5를 비교 가능한 실험 Block으로 배치하고 Namespace, 실행 순서 및 시스템 부하 차이를 기록한다.

다른 프로젝트에 영향을 주는 방식으로 Cluster 설정을 반복 변경하지 않는다.

단일 JVM 내부의 반복 측정값을 모두 독립적인 실험 표본으로 간주하지 않는다.

Configuration별 개별 Run의 통계도 별도로 계산한다.

## 11.4. Channel Restoration Microbenchmark

다음 지표를 측정한다.

- Complete Channel Restoration Latency
- SDK Restoration Latency
- Artifact Reading Latency
- SHA-256 Verification Latency
- Ed25519 Signature Verification Latency
- Complete Manifest Verification Latency
- D1 Cumulative Filter Callback Latency

기존 결과에서는 D1 Callback 시간의 평균과 중앙값 간 차이가 컸고, 일부 Outlier가 존재했다.

따라서 평균뿐 아니라 Median, p95 및 개별 Run의 분포를 함께 확인한다.

각 단계의 측정값을 기록할 수 있는 경우 동일한 실행 경로에서 직접 계측한다.

서로 다른 noisy end-to-end 측정값의 차이를 특정 컴포넌트의 정확한 실행 비용으로 단정하지 않는다.

Baseline에서 진단 목적으로 수행한 Signature Microbenchmark와 실제 복원 경로에서 집행된 검증 비용을 구분한다.

## 11.5. Sequential Transaction Workload

기존 순차 Workload를 재평가한다.

지원 기능:

- Asset Creation
- Asset Query
- Asset Update
- Asset Transfer

각 Configuration에서 실제 Transaction Commit 성공 여부를 확인한다.

측정 지표:

- Mean Transaction Latency
- Median Transaction Latency
- p95 Transaction Latency
- p99 Transaction Latency
- Committed Transaction Throughput
- Query Latency
- Transaction Failure Rate

순차 Transfer와 Query를 혼합한 기존 TPS 정의를 유지하는 경우 이를 명확히 표시한다.

이 수치를 Fabric의 최대 처리 능력으로 표현하지 않는다.

## 11.6. Concurrent Transaction Workload

공유 Cluster의 가용 자원 내에서 추가적인 동시 Workload를 수행한다.

우선 다음 Configuration을 비교한다.

- B0: Original SDK Behavior
- B5: Full ChannelGuard

가능한 경우 B4를 추가하여 Runtime Protection과 Deployment Protection의 차이도 확인한다.

동시 요청 수준은 다음을 우선 검토한다.

| Workload | Concurrent Clients |
|---|---|
| W1 | 1 |
| W2 | 2 |
| W3 | 4 |
| W4 | 8 |

각 지원 수준에 대해 최소 3회의 독립 실행을 목표로 하며, 자원이 충분하다면 5회로 확대한다.

동일한 Asset에 대한 불필요한 동시 변경으로 인한 충돌이 프레임워크 오버헤드와 혼동되지 않도록, 가능한 한 독립적인 정상 테스트 자산을 사용한다.

실제 Fabric Commit 결과를 기준으로 Throughput을 계산한다.

제출된 요청 수와 성공적으로 Commit된 Transaction 수를 구분한다.

다음 지표를 측정한다.

- Offered Request Rate
- Committed Transactions
- Transaction Throughput
- Mean and p95 Latency
- Transaction Failure Rate
- CPU Usage
- Memory Usage

동시 Workload에서도 정상적인 결과를 유지하는지 검증한다.

현재 Cluster에서 동시 요청 수준 8까지 안전하게 수행할 수 없다면 지원 가능한 수준까지만 실행한다.

최대 처리량이나 Saturation Point를 확인하지 않았다면 이에 대한 주장은 하지 않는다.

## 11.7. Kubernetes Deployment Overhead

다음 지표를 재측정한다.

- Admission API Round-trip Latency
- Mutation Handler Latency
- Validation Handler Latency
- Application Startup Time
- Pod Ready Time
- Deployment Wall Time
- Lifecycle Recovery Time

API Round-trip에 포함되는 kubectl 실행, 네트워크 및 Kubernetes API 비용과 Controller 내부 Handler 비용을 구분한다.

Pod Ready Time 측정에 사용한 Kubernetes Timestamp의 해상도 및 한계를 기록한다.

## 11.8. CPU and Memory Measurements

다음 자원 지표를 측정한다.

- JVM Process CPU Usage
- Container CPU Usage
- JVM Heap Usage
- Container Memory Usage
- CPU Throttling
- Controller CPU and Memory Usage

가능한 경우 Peak 및 Mean Memory Usage도 측정한다.

기존 실험에서는 Container Memory가 Workload 종료 시점 Snapshot이었으므로 이를 Peak Memory와 구분한다.

Peak 또는 Mean 측정이 환경상 불가능하다면 기존 Snapshot 지표를 유지하되 정확한 의미를 표시한다.

Controller 자원 비용은 Client Container 자원 비용과 구분한다.

## 11.9. Statistical Reporting

각 Metric에 대해 가능한 다음 값을 보고한다.

- Sample Count
- Independent Run Count
- Mean
- Median
- Standard Deviation
- p95
- p99
- Min / Max
- 95% Confidence Interval, 적용 가능한 경우

Confidence Interval은 독립 Run 또는 적절한 계층적 분석을 기준으로 계산한다.

동일 JVM에서 반복 측정된 모든 Sample을 독립 표본으로 간주하지 않는다.

표본이 적은 경우 p99 및 Confidence Interval의 해석 한계를 명시한다.

비교군 간 차이가 작고 실행 편차 범위에 포함되는 경우 다음과 같이 표현한다.

"No substantial performance degradation was observed under the evaluated workload."

단순히 평균 오버헤드가 음수라는 이유로 ChannelGuard가 성능을 개선한다고 주장하지 않는다.

통계적 동등성을 검증하는 별도 실험이 없다면 성능이 완전히 동일하다고 주장하지 않는다.

## 11.10. Required Figures

- Figure E4-1. Channel Restoration Latency across Configurations
- Figure E4-2. Restoration Cost Breakdown
- Figure E4-3. Transaction Latency Distribution
- Figure E4-4. Throughput across Concurrent Client Levels
- Figure E4-5. Transaction Latency across Concurrent Client Levels
- Figure E4-6. Kubernetes Admission and Startup Overhead
- Figure E4-7. CPU and Memory Overhead

가능한 경우 Error Bar 또는 Box Plot으로 측정 분포를 나타낸다.

기존 210.63% Restoration Overhead처럼 비율이 큰 결과는 절대 추가 시간도 함께 표시한다.

### Acceptance Criteria

- 기존보다 많은 독립 실행 및 실제 측정값 확보
- B0/B5에 대한 신뢰성 높은 비교
- 가능한 범위의 동시 Workload 평가
- 실제 Committed Transaction 기반 Throughput 계산
- Raw Data 및 Run-level Statistics 보존
- 측정 편차와 Outlier에 대한 명확한 해석
- 실제 확인된 결과만 사용한 그래프 생성

---

# Phase 12. E5 — Functional Correctness and Final Regression

## Objective

평가 과정에서 정상 Hyperledger Fabric Client의 기능이 유지되는지 체계적으로 검증한다.

기존 프로젝트의 핵심 Evaluation은 E1~E4로 유지하며, E5는 별도의 최종 Regression 및 Functional Validation이다.

## 12.1. Functional Test Matrix

다음 기능에 대해 B0와 B5를 비교한다.

| Function | Verification |
|---|---|
| Channel Creation | 정상 준비 단계 지원 |
| Channel Serialization | 정상 Artifact 생성 |
| Channel Restoration | 승인된 Channel 복원 |
| Channel Initialization | 정상 네트워크 연결 |
| Asset Creation | 정상 Commit 및 Ledger 반영 |
| Asset Query | 예상 결과 반환 |
| Asset Update | 예상 상태 변경 |
| Asset Transfer | 예상 Ownership 변경 |
| Pod Recreation | Artifact 재복원 및 서비스 복구 |
| Rolling Update | 보호된 상태로 정상 서비스 유지 |

동일한 초기 상태와 동일한 정상 작업 Sequence를 기반으로 비교한다.

실제 Ledger 상태를 확인하고 의미적으로 동일해야 하는 결과를 비교한다.

비교군 간 Transaction ID, Timestamp 및 기타 비결정적 Metadata가 다를 수 있으므로 단순한 Raw Byte 동일성을 요구하지 않는다.

## 12.2. Unit and Integration Tests

기존 Java Unit Test, Go Test 및 Integration Test를 모두 재수행한다.

다음 테스트가 포함되어 있는지 확인한다.

- D1 Policy Initialization
- D1 Class and Graph Validation
- D2 Signature and Hash Verification
- D2 Context and Revision Verification
- D3 Mutation and Validation
- Runtime Startup Gating
- Normal Fabric Transaction
- Protected Client Lifecycle

기존 구현 또는 정책이 변경되었다면 변경된 부분에 대한 Regression Test를 추가한다.

## 12.3. End-to-End Regression

최종 통합 검증은 다음 순서로 수행한다.

1. 실제 Fabric Network 정상 상태 확인
2. 승인된 Channel Artifact 준비
3. Manifest 생성 및 서명
4. ChannelGuard 정책 준비
5. Kubernetes Security Controller 확인
6. Protected Client Deployment
7. D1/D2 Initialization
8. 정상 Channel 복원
9. 실제 Asset Creation 및 Query
10. 실제 Asset Transfer
11. Client Pod Recreation
12. 승인된 Channel 재복원
13. 정상 Transaction 수행
14. 무해한 객체에 대한 독립적인 정책 검증
15. 승인되지 않은 Channel Context에 대한 검증
16. 보호 설정 누락에 대한 Admission 검증

D1, D2, D3가 실제로 통합된 상태에서 정상 서비스가 유지되는지 확인한다.

### Metrics

- Functional Test Pass Rate
- Expected Ledger State Agreement
- Unit Test Pass Count
- Integration Test Pass Count
- End-to-End Regression Verdict

### Acceptance Criteria

- 기존 정상 기능 유지
- B0/B5의 정상 Ledger 결과 일치
- 기존 Unit/Integration Test 결과 보존
- 실제 통합 Regression 성공
- 신규 Regression이 발견되면 원인과 수정 여부 기록

---

# Phase 13. Related Work Finalization

기존에 조사한 선행연구를 공식 학회 페이지 및 원문을 기반으로 검증하고 최종 정리한다.

우선 검토할 연구는 다음과 같다.

1. Automatic Policy Synthesis and Enforcement for Protecting Untrusted Deserialization — NDSS 2024, DeseriGuard
2. Precise and Effective Gadget Chain Mining through Deserialization Guided Call Graph Construction — USENIX Security 2025, FLASH
3. in-toto: Providing farm-to-table guarantees for bits and bytes — USENIX Security 2019
4. Security Misconfigurations in Open Source Kubernetes Manifests: An Empirical Study — ACM TOSEM
5. Hyperledger Fabric: A Distributed Operating System for Permissioned Blockchains — EuroSys 2018

추가로 Java 역직렬화 보호, 블록체인 클라이언트 보안, Kubernetes Admission 기반 보안과 직접적으로 관련된 권위 있는 연구를 확인한다.

다음 학회 및 저널을 우선 고려한다.

- IEEE S&P
- USENIX Security
- ACM CCS
- NDSS
- OSDI
- SOSP
- EuroSys
- IEEE DSN
- ACM TOSEM

직접적인 관련성이 없는 연구를 숫자를 채우기 위해 추가하지 않는다.

각 연구에 대해 다음을 정리한다.

- Exact Paper Title
- Authors
- Venue and Year
- Official URL
- Target Problem
- Core Mechanism
- Evaluation Scope
- Relationship to ChannelGuard
- Verified Differences

관련 논문이 실제로 제공하지 않는 기능이나 한계를 임의로 추정하지 않는다.

기존 제목, 학회 또는 연도가 잘못되었다면 공식 출처를 기준으로 수정한다.

## Related Work Comparison

다음 비교 축을 우선 검토한다.

| Capability | Description |
|---|---|
| Deserialization Protection | 객체 역직렬화 정책 집행 |
| Context-specific Filtering | 실행 Context별 정책 적용 |
| Artifact Integrity | 암호학적 산출물 검증 |
| Application Context Binding | 특정 애플리케이션과 산출물 간 승인 관계 |
| Blockchain-specific Channel Verification | 블록체인 Channel 상태 검증 |
| Kubernetes Lifecycle Enforcement | Kubernetes 배포 과정의 자동 보호 |

각 연구의 Scope가 서로 다르므로 단순한 O/X 비교표만으로 우월성을 주장하지 않는다.

Java Native Serialization Filtering과 Kubernetes Native Admission 기능도 기존 기술 비교에 포함한다.

ChannelGuard의 기여는 새로운 암호학적 알고리즘이나 범용 역직렬화 방어 기술을 최초로 제안한 것이 아니라, 실제 Legacy Blockchain Client에서 이러한 보호 기능을 Kubernetes 환경에 맞게 통합하고 검증한 것이다.

또한 공식 권고에서 제시하는 Fabric Gateway API 마이그레이션이 근본적인 해결 방향임을 명시한다.

ChannelGuard는 즉각적인 마이그레이션이 어려운 Legacy Client를 대상으로 하는 보호 프레임워크이다.

### Deliverables

- `related_work/verified_references.md`
- `related_work/comparison.csv`
- `related_work/comparison.md`
- `related_work/references.bib`

---

# Phase 14. Final Result Consolidation

## 14.1. Before and After Evaluation Summary

기존 결과와 신규 강화 평가 결과를 비교하는 표를 생성한다.

| Metric | Previous Evaluation | Strengthened Evaluation | Interpretation |
|---|---|---|---|
| Distinct Unauthorized Fixtures | 1 | Actual | |
| Normal Channel Configurations | Existing | Actual | |
| Channel Integrity Test Cases | 9 negative cases | Actual | |
| Lifecycle Scenarios | Existing | Actual | |
| Independent Performance Runs | 15 | Actual | |
| Measured Restorations | 450 | Actual | |
| Committed Transactions | 300 | Actual | |
| Ledger Queries | 300 | Actual | |
| Concurrent Workloads | Not evaluated | Actual | |
| Final Regression | PASS | Actual | |

테스트 표본 수가 증가한 것과 프레임워크의 실제 성능 또는 보안 효과가 개선된 것을 혼동하지 않는다.

구현을 수정하지 않았다면 결과를 프레임워크 성능 향상이라고 표현하지 않는다.

## 14.2. Security Claim Validation

다음 주장에 대해 실제 평가 결과로 뒷받침되는지 확인한다.

### Claim 1

ChannelGuard enforces context-specific deserialization policies in the original Fabric Java SDK.

### Claim 2

ChannelGuard prevents restoration of channel artifacts that do not satisfy the approved application context and artifact integrity policies.

### Claim 3

ChannelGuard automatically enforces required protection settings across the evaluated Kubernetes workload lifecycles.

### Claim 4

ChannelGuard preserves normal blockchain client functionality.

### Claim 5

ChannelGuard introduces limited steady-state transaction overhead under the evaluated workloads, while adding measurable restoration and admission costs.

각 Claim의 판정은 다음 중 하나로 기록한다.

- SUPPORTED
- PARTIALLY SUPPORTED
- NOT SUPPORTED
- NOT TESTED

각 Claim에 대한 실제 코드 위치, Raw Data, Test ID 및 Figure를 연결한다.

D2의 사전 검증이 특정 입력을 차단한 경우 이를 D1의 효과로 중복 집계하지 않는다.

D1의 독립 평가 결과와 통합 프레임워크에서의 Defense-in-depth 역할을 구분한다.

신뢰된 서명 주체 및 정적 Artifact 승인 정책을 전제로 하는 현재 Threat Model에서 각 보호 기능이 제공하는 보장을 과장하지 않는다.

## 14.3. Final Presentation Figures

프로젝트 발표에 바로 활용할 수 있도록 실제 결과 기반의 핵심 그림을 생성한다.

다음 그림을 우선 선정한다.

1. Motivating Example: Original SDK vs. D1 Protection
2. Overall ChannelGuard Architecture
3. Deserialization Protection Effectiveness
4. Channel State Integrity Verification
5. Kubernetes Lifecycle Protection Coverage
6. Channel Restoration Overhead
7. Transaction Performance under Sequential and Concurrent Workloads
8. Related Work Comparison

상세 평가 그래프는 별도로 보존하되, 발표 자료에는 가장 핵심적인 결과를 선택한다.

모든 Figure에는 다음 정보를 포함한다.

- 정확한 Axis Label 및 Unit
- Baseline Legend
- 실제 Sample Count
- 필요한 경우 Error Bar
- 측정 조건에 대한 설명

보안 평가 그래프에서는 비율뿐 아니라 분자와 분모도 확인할 수 있도록 한다.

모든 그래프는 실제 측정 데이터를 기반으로 생성한다.

PNG, SVG 및 생성에 사용한 CSV/JSON과 Plot Script를 보존한다.

## 14.4. Final Presentation Summary

다음 구조를 기반으로 발표용 문서를 작성한다.

| Section | Content |
|---|---|
| Background | Hyperledger Fabric, Kubernetes, Java Serialization |
| Motivating Example | CVE-2026-41586 및 실제 SDK 경로 확인 |
| Problem Statements | P1, P2, P3 |
| Scope and Threat Model | 정확한 실험 및 신뢰 범위 |
| Approaches | A1, A2, A3 |
| Overall Architecture | ChannelGuard |
| System Details | D1, D2, D3 |
| Experimental Environment | 실제 Fabric 및 Kubernetes 환경 |
| Evaluation 1 | Deserialization Protection |
| Evaluation 2 | Channel State Integrity |
| Evaluation 3 | Kubernetes Lifecycle Protection |
| Evaluation 4 | Performance Overhead |
| Functional Validation | 정상 기능 및 Regression |
| Related Work | 검증된 선행연구 |
| Conclusion | 실제 구현 및 평가를 통해 확인한 기여 |

각 페이지에 사용할 영문 제목, 핵심 영문 Bullet 2~4개, 대표 그림 또는 표, 실제 측정값을 작성한다.

측정하지 않은 결과나 입증되지 않은 보장은 삽입하지 않는다.

---

# Phase 15. Final Freeze and Reproducibility

모든 평가 종료 이후 구현과 결과를 최종적으로 동결한다.

다음 항목을 보존한다.

- Final Source Code
- SDK and Dependencies
- Build Scripts
- Kubernetes Manifests
- ChannelGuard Policies
- Application Bundle Manifest
- Evaluation Scripts
- Raw Measurement Data
- Aggregated Results
- Figures
- Related Work References
- Reproduction Instructions

기존 구현 Hash와 최종 구현 Hash를 비교한다.

코드 변경이 있었다면 다음 정보를 제공한다.

| Item | Description |
|---|---|
| Changed Files | 실제 변경 파일 |
| Reason | 변경이 필요한 이유 |
| Functional Impact | 구현 기능에 미치는 영향 |
| Security Impact | 보안 정책에 미치는 영향 |
| Evaluation Impact | 기존 평가와 비교 가능 여부 |
| Regression Result | 수정 후 검증 결과 |

현재 프로젝트는 공유 Kubernetes Cluster를 사용하므로 전체 Cluster를 삭제하거나 재설치하여 재현성을 검증하지 않는다.

프로젝트가 직접 생성한 리소스의 안전한 재배포 및 검증을 우선한다.

전체 Fresh Installation을 검증하지 않았다면 해당 사실을 명시한다.

---

# Final Deliverables

신규 평가 디렉터리에 다음 문서를 생성한다.

```text
reports/
├── FINAL_STRENGTHENING_VERDICT.md
├── FINAL_IMPLEMENTATION_STATUS.md
├── FINAL_SECURITY_EVALUATION.md
├── FINAL_PERFORMANCE_EVALUATION.md
├── FINAL_FUNCTIONAL_VALIDATION.md
├── FINAL_RELATED_WORK.md
├── FINAL_LIMITATIONS.md
├── CLAIM_VALIDATION_MATRIX.md
├── PRESENTATION_SUMMARY.md
└── REPRODUCIBILITY.md
```

추가로 다음 Machine-readable 결과를 생성한다.

```text
evaluation_summary.json
test_case_results.csv
performance_summary.csv
performance_run_level.csv
lifecycle_summary.csv
functional_regression.json
claim_validation.json
implementation_hashes.json
```

모든 결과에서 기존 Evaluation과 신규 Evaluation을 구분한다.

원본 데이터와 그래프의 연결 관계를 명확하게 유지한다.

---

# Final Acceptance Criteria

전체 Final Evaluation Strengthening은 다음 조건을 기준으로 판정한다.

## Mandatory

- 기존 ChannelGuard Architecture 및 Problem–Approach–Detail 구조 유지
- 기존 구현 및 평가 결과 보존
- E1의 독립적인 무해한 객체 테스트 다양성 확대
- 정상 Channel 구성에 대한 호환성 확인
- E2의 실제 Channel 및 Ledger 검증 반복
- E3의 Lifecycle 및 설정 누락 검증 반복
- B0/B5의 성능 평가 독립 실행 확대
- 정상 Fabric Client 기능에 대한 최종 Regression 수행
- 실제 측정 결과 기반 Figure 생성
- 관련 연구 및 공식 출처 검증
- 최종 보고서 및 재현 방법 작성

## Additional Targets

- 모든 성능 비교군에서 독립 실행 10회 이상
- 여러 동시 요청 수준의 Workload 평가
- Controller 자체의 CPU 및 Memory 비용 측정
- 추가적인 정상 Channel 구성 검증
- 단순 Artifact 보호 방식과의 기능 또는 실험 비교

Additional Target을 달성하지 못한 경우 Mandatory Criteria까지 실패했다고 판단하지는 않되, 실제 달성 범위와 제약을 명확하게 기록한다.

다음 경우에는 전체 PASS로 판정하지 않는다.

- 기존 결과만 재정리하고 실제 신규 평가를 수행하지 않은 경우
- 실제 Fabric Network가 아닌 Mock 환경에서 결과를 생성한 경우
- 테스트 실행 없이 결과를 예상값으로 채운 경우
- 기존 단일 테스트를 반복한 횟수만 늘리고 다양성이 증가했다고 주장하는 경우
- 보호 기능이 실제 실행되지 않았는데 설정만 확인한 경우
- 정상 Blockchain Transaction에 대한 검증이 누락된 경우
- 실제 측정값보다 과장된 보안 또는 성능 보장을 주장하는 경우

---

# Execution Instructions

지금부터 Phase 7부터 Phase 15까지 순차적으로 수행한다.

기존 ChannelGuard 구현을 유지하면서 가능한 범위에서 실제 테스트 실행, 반복 측정, Raw Data 수집, 그래프 생성 및 최종 문서 작성을 완료한다.

설계 및 계획 문서를 작성하는 것만으로 완료 처리하지 않는다.

중간에 환경 또는 자원 문제로 특정 평가를 완료할 수 없다면 다른 독립적인 평가를 계속 진행한다.

발견된 실패 결과를 숨기거나 제외하지 않는다.

최종 응답은 다음 구조로 작성한다.

1. Overall Verdict
2. 기존 구현 보존 여부
3. Phase별 완료 상태
4. E1 강화 평가 결과
5. E2 강화 평가 결과
6. E3 강화 평가 결과
7. E4 강화 평가 결과
8. E5 Functional Regression 결과
9. 기존 평가 대비 신규 표본 및 평가 범위
10. 실제 측정된 핵심 보안 효과
11. 실제 측정된 성능 오버헤드
12. Related Work 최종 정리
13. 확인된 한계 및 미완료 항목
14. 구현 변경 여부
15. 최종 평가 결과 및 Figure 경로
16. 재현 방법

최종 판정은 PASS, PARTIAL, FAIL, BLOCKED 중 하나로 기록한다.

평가를 강화하는 과정에서 기존 결과와 다른 결과가 발생하면 신규 결과를 그대로 보고하고 원인을 분석한다.

The final objective is to produce a frozen, reproducible ChannelGuard prototype with strengthened and accurately scoped experimental results suitable for a complete project presentation.

Begin with Phase 7.