# ChannelGuard: Kubernetes-native Protection for Legacy Blockchain Clients

## 0. Project Objective

본 프로젝트의 목표는 Kubernetes 환경에서 실행되는 Hyperledger Fabric 기반 블록체인 클라이언트의 안전한 Channel 복원과 일관된 보안 정책 적용을 지원하는 경량 프레임워크인 **ChannelGuard**를 설계, 구현 및 평가하는 것이다.

프로젝트의 Motivating Example은 Hyperledger Fabric Java SDK에 보고된 CVE-2026-41586이다.

본 작업은 CVE에 대한 공격 도구 개발이 아니라, 공개적으로 문서화된 소프트웨어 결함의 원인을 확인하고 해당 결함을 완화하기 위한 방어 메커니즘을 구현하는 프로젝트이다.

모든 실험은 내가 관리하는 서버 내의 독립적인 Kubernetes 실험 환경에서 수행한다. 외부 블록체인 네트워크, 제3자 시스템 및 운영 서비스는 실험 대상에 포함하지 않는다.

### 핵심 목표

1. 실제 Kubernetes 환경에서 Hyperledger Fabric 네트워크와 Legacy Java SDK 기반 Client Application을 구축한다.
2. 공식 CVE 권고 및 SDK 소스 코드를 기반으로 안전하지 않은 Channel 역직렬화 문제를 분석한다.
3. 세 가지 Problem Statement에 대응하는 세 가지 방어 메커니즘을 구현한다.
4. 각 방어 메커니즘의 독립적인 효과와 통합 프레임워크의 효과를 검증한다.
5. 실제 블록체인 Transaction을 이용하여 기능적 정확성과 성능 오버헤드를 평가한다.

본 프로젝트는 논문 제출을 위한 대규모 연구 시스템이 아니라, 명확한 문제 정의와 실제 동작하는 방어 프레임워크, 재현 가능한 평가 결과를 포함하는 완성도 높은 시스템 보안 프로젝트를 목표로 한다.

---

## 1. Project Safety and Execution Constraints

다음 조건을 준수한다.

- 실험은 로컬 Kubernetes 환경 및 별도로 구성한 테스트 Namespace에서만 수행한다.
- 실제 운영 환경 및 기존 서버 서비스에 영향을 주지 않는다.
- 공개 블록체인 네트워크에 연결하지 않는다.
- CVE 검증은 공식 소스 코드 분석, 무해한 직렬화 객체, 단위 테스트 및 런타임 계측을 이용한다.
- 공격용 Payload, Gadget Chain, 임의 코드 실행 또는 외부 시스템을 대상으로 하는 테스트는 구현하거나 실행하지 않는다.
- 비인가 객체 처리 여부는 JVM Filter Decision, Exception, Method Execution Trace 등의 안전한 관찰 지표로 확인한다.
- 모든 인증서, 개인키 및 블록체인 Identity는 프로젝트 전용 테스트 데이터를 사용한다.
- 기존 시스템 설정, Kubernetes Cluster, Docker Container, Volume 및 다른 프로젝트의 파일을 임의로 제거하지 않는다.
- 시스템 전체에 영향을 주는 설정 변경은 수행하지 않는다.
- 공식 소프트웨어 및 의존성 다운로드를 제외한 불필요한 외부 통신을 발생시키지 않는다.
- 실험에 필요한 권한은 최소한으로 유지한다.

어떤 검증이 안전한 테스트 범위에서 수행될 수 없다면 해당 항목을 BLOCKED 또는 NOT TESTED로 명시하고, 가능한 다른 방어 검증을 계속 진행한다.

안전한 기능 검증 결과를 실제 임의 코드 실행 재현 결과라고 표현하지 않는다.

---

## 2. Research Structure

다음 Problem–Approach–Detail 매핑을 프로젝트의 기본 구조로 유지한다.

| Problem Statement | Approach | System Detail |
|---|---|---|
| P1. Unsafe Channel Deserialization | A1. Context-aware Deserialization Protection | D1. Channel Deserialization Enforcer |
| P2. Untrusted Channel State Restoration | A2. Verified Channel State Restoration | D2. Channel Integrity Verifier |
| P3. Inconsistent Protection across Pod Lifecycles | A3. Lifecycle-aware Security Enforcement | D3. Kubernetes Security Controller |

### P1. Unsafe Channel Deserialization

Legacy Blockchain SDK는 직렬화된 Channel 객체를 복원하는 과정에서 충분한 객체 유형 검증을 제공하지 않을 수 있다.

Motivating Example으로 CVE-2026-41586을 사용한다.

### P2. Untrusted Channel State Restoration

객체의 자료형과 구조가 정상이라는 사실만으로 해당 객체가 특정 블록체인 애플리케이션에서 사용하도록 승인된 Channel 정보를 포함한다고 보장할 수 없다.

Channel Artifact의 출처, 무결성, Application Context 및 승인된 Revision을 별도로 검증할 필요가 있다.

### P3. Inconsistent Protection across Pod Lifecycles

Kubernetes에서 블록체인 클라이언트를 재배포하거나 새로운 Deployment Revision을 생성할 때 필요한 보안 정책이 누락될 수 있다.

모든 대상 Client Pod에 D1과 D2의 보호 기능을 일관되게 적용하는 자동화된 배포 보호 메커니즘이 필요하다.

P2와 P3은 별도의 신규 CVE가 아니라 P1의 방어를 완성하기 위한 독립적인 보안 문제로 정의한다.

---

## 3. Scope and Threat Model

### Scope

- Kubernetes 기반 Hyperledger Fabric Network
- Hyperledger Fabric Java SDK 기반 Client Application
- Serialized Channel Artifact
- Channel Restoration Lifecycle
- Kubernetes Client Deployment Lifecycle

### Threat Model

다음과 같은 상황을 통제된 실험 환경에서 검증한다.

- 승인되지 않은 유형의 직렬화 객체가 Channel 복원 인터페이스에 전달되는 상황
- 정상적인 객체 유형이지만 다른 Application Context에 해당하는 Channel Artifact가 제공되는 상황
- 저장된 테스트 Channel Artifact의 무결성이 손상된 상황
- 승인되지 않은 Revision의 Channel Artifact가 제공되는 상황
- 운영상의 설정 누락으로 새로운 Client Pod에 보호 정책이 적용되지 않은 상황

### Trusted Components

- Kubernetes Control Plane
- 승인된 Client Container Image
- ChannelGuard Protection Modules
- Channel Artifact를 생성하고 승인하는 관리 주체
- 신뢰된 정책 저장소 및 검증용 공개키

### Out of Scope

- Host Kernel Compromise
- Kubernetes Administrator Compromise
- Fabric Consensus Protocol Compromise
- 실제 공격 코드 및 임의 코드 실행 검증
- 공개 블록체인 네트워크에 대한 테스트
- 이미 완전히 침해된 JVM 내부의 모든 실행에 대한 격리
- 범용 Java 역직렬화 취약점 전체에 대한 완전한 방어

---

## 4. Project Directory and Artifact Management

기존 프로젝트와 충돌하지 않는 독립적인 작업 디렉터리를 생성한다.

권장 구조는 다음과 같다.

```text
ChannelGuard/
├── README.md
├── docs/
│   ├── problem_statements.md
│   ├── motivating_example.md
│   ├── threat_model.md
│   ├── architecture.md
│   ├── feasibility.md
│   └── related_work.md
├── environment/
│   ├── kubernetes/
│   ├── fabric/
│   └── scripts/
├── client/
│   ├── src/
│   ├── tests/
│   └── Dockerfile
├── channelguard/
│   ├── deserialization-enforcer/
│   ├── integrity-verifier/
│   └── security-controller/
├── policies/
│   ├── deserialization/
│   ├── channel/
│   └── deployment/
├── evaluation/
│   ├── E1_deserialization/
│   ├── E2_integrity/
│   ├── E3_deployment/
│   ├── E4_performance/
│   ├── raw/
│   ├── figures/
│   └── reports/
├── scripts/
├── results/
└── PROJECT_STATUS.md
```

필요에 따라 디렉터리 구조를 조정할 수 있으나, 구현 코드와 평가 코드 및 실제 측정 결과는 명확하게 분리한다.

모든 Phase에서 다음을 기록한다.

- 수행한 작업
- 생성하거나 수정한 파일
- 사용한 소프트웨어 버전
- 실행한 테스트
- 실제 결과 및 로그 위치
- 확인된 문제점
- 완료되지 않은 기능
- 다음 단계의 의존성

---

# Phase 0. Resource Preflight and Technical Verification

본격적인 구현 전에 현재 서버 환경과 기술적 실현 가능성을 확인한다.

## 0.1. Server Environment

다음 항목을 확인한다.

- Operating System
- CPU Architecture and Core Count
- Available Memory
- Available Disk Space
- Docker 또는 호환 Container Runtime
- Kubernetes 및 kubectl 설치 여부
- Kind 또는 사용 가능한 독립 테스트 Cluster
- Java 및 Maven
- Go
- Python
- 현재 실행 중인 서비스와 프로젝트 간 충돌 가능성

환경을 변경하기 전에 기존 상태를 기록한다.

필요한 자원이 부족하거나 기존 서비스에 영향을 줄 가능성이 있다면 해당 제약을 명시하고, 무리하게 시스템 전체를 변경하지 않는다.

## 0.2. Official Source Verification

다음 공식 자료를 우선적으로 확인한다.

- CVE-2026-41586:
  https://nvd.nist.gov/vuln/detail/CVE-2026-41586

- GitHub Security Advisory:
  https://github.com/advisories/GHSA-prf8-cf2x-rhx7

- Hyperledger Fabric Java SDK:
  https://github.com/hyperledger/fabric-sdk-java

- Fabric Samples:
  https://github.com/hyperledger/fabric-samples

- Fabric Documentation:
  https://hyperledger-fabric.readthedocs.io/

- Java Serialization Filtering:
  https://docs.oracle.com/en/java/javase/17/core/serialization-filtering1.html

- JEP 415:
  https://openjdk.org/jeps/415

- Kubernetes Admission Controllers:
  https://kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/

공식 자료를 기반으로 다음을 확인한다.

1. CVE의 실제 영향 범위와 공개된 수정 상태
2. 영향받는 Fabric Java SDK 버전
3. Channel 직렬화 및 복원 관련 API
4. Java SDK의 Java 17 호환성
5. Fabric Server와 Legacy Java SDK 간의 호환성
6. Kubernetes Test Network 구축 가능성
7. JVM ObjectInputFilter 적용 가능성
8. Kubernetes Admission Webhook 적용 가능성

현재 프로젝트 설계의 가정과 실제 공식 문서 또는 소스 코드가 다른 경우, 해당 차이를 기록하고 기술적으로 타당한 방향으로 수정한다.

특히 공식 자료에 접근할 수 없는 경우 CVE 정보나 API 동작을 임의로 추정하지 않는다.

### Deliverables

- `docs/feasibility.md`
- `results/environment_preflight.md`
- `results/version_manifest.json`

---

# Phase 1. Environment Setup

## 1.1. Kubernetes Test Environment

독립적인 Kubernetes 테스트 환경을 구축한다.

우선적으로 다음 구성을 검토한다.

| Component | Preferred Configuration |
|---|---|
| Kubernetes | Kind 또는 기존 독립 실험 Cluster |
| Fabric Server | 호환 가능한 Fabric 2.5.x |
| Legacy Client SDK | Fabric Java SDK 2.2.26 |
| Java | OpenJDK 17 |
| Build Tool | Maven |
| Controller | Go |
| Chaincode | Asset Transfer Basic |

버전은 공식 자료 및 실제 호환성 검증을 기반으로 확정하고 고정한다.

기존 시스템에 Kubernetes Cluster가 존재한다면 현재 Context를 확인한다. 프로젝트 전용 Cluster 또는 명시적으로 허용된 실험 Namespace만 사용한다.

## 1.2. Hyperledger Fabric Deployment

공식 Fabric Kubernetes Test Network를 우선적으로 사용한다.

가능한 한 다음 구성 요소를 실제 Kubernetes Pod로 배포한다.

- Fabric CA
- Organization 1 Peer
- Organization 2 Peer
- Ordering Service
- Client Application
- Asset Transfer Chaincode

Mock Blockchain 또는 단순 HTTP 서버를 실제 Fabric Network의 대체물로 사용하지 않는다.

## 1.3. Multi-channel Configuration

두 개의 테스트 Channel을 구성한다.

- `channel-a`
- `channel-b`

각 Channel에 Asset Transfer Chaincode를 배포하고 구분 가능한 정상 테스트 데이터를 저장한다.

두 Channel의 Ledger 상태가 서로 독립적인지 확인한다.

Client Application은 두 Channel에 대해 정상적으로 접근할 수 있는 프로젝트 전용 테스트 Identity를 사용한다.

## 1.4. Legacy Java Client

실제 Fabric Java SDK를 이용하는 Client Application을 구현한다.

지원 기능은 다음과 같다.

- Channel Initialization
- Channel Serialization
- Channel Restoration
- Asset Creation
- Asset Query
- Asset Update
- Asset Transfer

Channel Artifact는 프로젝트 전용 PersistentVolume 또는 해당 환경에서 지원되는 영속 스토리지에 저장한다.

Pod 재생성 이후 저장된 Channel Artifact를 다시 사용하는 정상 복원 기능을 구현한다.

### Phase 1 Acceptance Criteria

- 실제 Fabric Network가 Kubernetes에서 정상적으로 실행된다.
- Legacy Java SDK Client가 Fabric Network와 정상적으로 통신한다.
- 두 개의 독립적인 Channel이 존재한다.
- 각 Channel에서 실제 Transaction 제출 및 Ledger 조회가 성공한다.
- Channel 직렬화 및 복원이 정상적으로 수행된다.
- Client Pod 재생성 이후 Channel 복원 및 정상 Transaction이 성공한다.

### Deliverables

- Kubernetes Deployment Manifests
- Fabric Deployment Scripts
- Legacy Java Client Source Code
- Baseline Transaction Logs
- Channel Restoration Logs
- `results/phase1_environment_report.md`

---

# Phase 2. Motivating Example Verification

## 2.1. CVE Root Cause Analysis

CVE-2026-41586의 공식 보안 권고와 실제 Fabric Java SDK 소스 코드를 분석한다.

다음 사항을 확인한다.

- 영향받는 SDK 버전
- 관련 클래스 및 메서드
- Channel Artifact 복원 과정
- Java Object Deserialization 경로
- SDK 자체에서 제공하는 객체 유형 검증 여부
- JVM의 외부 역직렬화 정책 적용 가능성
- 취약점이 성립하기 위한 입력 및 애플리케이션 조건

실제 코드 위치와 공식 출처를 문서화한다.

CVE가 Fabric Peer나 Orderer 자체의 결함인지, Legacy Client SDK의 결함인지 명확하게 구분한다.

## 2.2. Benign Runtime Verification

실제 Legacy SDK의 Channel 복원 API를 이용하여 안전한 테스트를 수행한다.

다음 테스트를 구성한다.

| Test | Description |
|---|---|
| M1 | 정상적인 Serialized Channel Artifact 복원 |
| M2 | 무해한 일반 Serializable Test Fixture에 대한 SDK 처리 결과 관찰 |
| M3 | 손상된 테스트 직렬화 데이터에 대한 오류 처리 확인 |
| M4 | 정상 Channel Artifact 복원 이후 실제 Transaction 수행 |

테스트 객체는 단순 데이터 필드만 포함하는 무해한 객체를 사용한다. 별도의 동작을 수행하는 역직렬화 Hook이나 부작용을 유발하는 기능을 포함하지 않는다.

SDK의 객체 처리 결과는 정상 반환, 타입 오류, 입력 오류, JVM 계측 로그 등을 통해 관찰한다.

실제 객체 처리가 이루어졌는지, 단순히 후속 타입 검사에서 오류가 발생했는지를 구분한다.

### Verification Criteria

다음 사항을 구분하여 기록한다.

- 공식 CVE Root Cause 확인 여부
- 실제 SDK Source Path 확인 여부
- 실제 SDK를 통한 무해한 입력 처리 확인 여부
- Kubernetes 환경에서 동일한 SDK 경로 실행 여부

임의 코드 실행 가능성은 공식 권고에 기재된 보안 영향으로만 설명한다. 본 프로젝트에서 이를 실행 검증했다고 주장하지 않는다.

### Deliverables

- `docs/motivating_example.md`
- `evaluation/E1_deserialization/baseline/`
- SDK Source References
- Benign Runtime Test Logs
- `results/phase2_motivating_example_report.md`

---

# Phase 3. Detail 1 Implementation

## Channel Deserialization Enforcer

### Objective

실제 Fabric Java SDK의 Channel 복원 과정에 Context-specific Object Deserialization Policy를 적용한다.

기존 SDK 소스 코드를 직접 수정하지 않는 것을 우선한다.

## 3.1. Normal Object Profile Collection

정상적인 Channel 생성, 직렬화 및 복원 과정에서 사용되는 객체 유형과 객체 그래프 특성을 수집한다.

다음 항목을 기록한다.

- Class Names
- Object Graph Depth
- Reference Count
- Array Length
- Serialized Input Size

두 Channel 및 여러 정상 구성에서 데이터를 수집한다.

정상 객체에서 관찰된 클래스 목록을 그대로 자동 허용하지 않는다. 필요한 클래스인지 검토하고 명시적으로 승인된 정책을 생성한다.

## 3.2. Deserialization Policy

다음 항목을 포함하는 정책을 구성한다.

- Approved Class Allowlist
- Maximum Object Depth
- Maximum Reference Count
- Maximum Array Length
- Maximum Input Size
- Default Rejection Policy

가능한 한 광범위한 패키지 단위 허용보다 필요한 클래스 단위 정책을 사용한다.

정상적인 Channel 복원과 호환되지 않는 정책은 원인을 분석하고 수정한다.

## 3.3. Runtime Enforcement

Java에서 공식적으로 지원하는 다음 기능을 우선 사용한다.

- `ObjectInputFilter`
- `jdk.serialFilter`
- `jdk.serialFilterFactory`

초기 구현은 Channel 복원을 수행하는 전용 Client JVM에서 검증한다.

Context-specific Filtering이 필요한 경우 실제 API 지원 및 필터 적용 범위를 확인한 뒤 구현한다.

실제 SDK가 생성하는 ObjectInputStream에 정책이 적용되는지 검증한다.

전체 입력 크기 제한은 필요할 경우 역직렬화 이전 단계에서 별도로 적용한다.

다음 사항을 확인한다.

- 허용된 정상 Channel Artifact는 복원된다.
- 정책에 등록되지 않은 무해한 테스트 객체는 거부된다.
- 제한된 객체 그래프 정책이 의도한 대로 집행된다.
- 보호 정책 초기화에 실패하면 Channel 복원을 시작하지 않는다.
- 정상 Transaction 기능이 유지된다.

단순히 정책 파일을 생성하거나 Filter 설정을 출력하는 것으로 구현 완료를 판정하지 않는다.

실제 SDK 실행 과정의 필터 판정과 복원 결과를 검증한다.

### Phase 3 Acceptance Criteria

- 실제 Legacy SDK에서 D1이 동작한다.
- 승인된 정상 Channel Artifact 복원이 성공한다.
- 비인가 테스트 객체에 대한 Reject Decision이 확인된다.
- 정상 Fabric Transaction이 성공한다.
- 정책 초기화 및 오류 처리 동작이 검증된다.

### Deliverables

- `channelguard/deserialization-enforcer/`
- Class Policy Generator
- Runtime Filter Implementation
- Approved Policy Files
- Unit and Integration Tests
- `results/phase3_detail1_report.md`

---

# Phase 4. Detail 2 Implementation

## Channel Integrity Verifier

### Objective

정상적인 객체 유형이라도 승인되지 않은 Channel Artifact가 복원되지 않도록 Artifact의 출처, 무결성 및 Application Context를 검증한다.

## 4.1. Signed Channel Artifact

신뢰된 준비 단계에서 정상 Channel Artifact를 생성한다.

Artifact Metadata에는 다음 정보를 포함한다.

```json
{
  "schemaVersion": 1,
  "application": "asset-transfer-client",
  "namespace": "fabric-client",
  "channel": "channel-a",
  "organization": "Org1MSP",
  "sdkVersion": "2.2.26",
  "revision": 1,
  "artifactHash": "<SHA-256>"
}
```

Manifest는 모호하지 않은 정규화 형식으로 직렬화하고 전체 내용에 전자서명을 적용한다.

우선적으로 다음 기술을 검토한다.

- SHA-256
- Ed25519
- Java Cryptography API

테스트 전용 Signing Key를 생성한다.

Signing Private Key는 Client Pod에서 접근할 수 없도록 별도의 신뢰된 준비 환경에서 관리한다. Client Pod에는 검증용 공개키만 제공한다.

## 4.2. Trusted Context Policy

현재 Client Application에 사용하도록 승인된 정보를 별도의 신뢰된 정책으로 구성한다.

- Application ID
- Kubernetes Namespace
- Expected Channel
- Expected Organization
- Approved SDK Version
- Approved Artifact Revision
- Trusted Verification Key

Artifact 자체에 포함된 Metadata만 신뢰하지 않는다.

Artifact Metadata를 별도로 관리되는 신뢰된 Context Policy와 비교한다.

## 4.3. Verified Restoration

Channel 복원은 다음 순서로 수행한다.

1. 제한된 크기의 Channel Artifact를 메모리로 읽는다.
2. Manifest 형식 및 필수 필드를 확인한다.
3. 전자서명을 검증한다.
4. Artifact Hash를 검증한다.
5. Application Context를 확인한다.
6. 승인된 Revision을 확인한다.
7. 검증된 동일한 Byte Array를 D1이 적용된 SDK 복원 경로에 전달한다.
8. 복원된 Channel의 식별 정보를 확인한다.
9. 모든 검증이 성공한 경우에만 Channel Initialization 및 서비스 시작을 허용한다.

검증한 데이터를 다른 파일에서 다시 읽어 복원하는 방식은 사용하지 않는다.

최초 프로토타입은 승인된 정적 Channel Artifact를 대상으로 하며, 복잡한 분산 서명 서비스 또는 동적 키 관리 시스템은 구현 범위에서 제외한다.

## 4.4. Independent Effectiveness Test

D1만 적용한 경우와 D1+D2를 적용한 경우를 비교한다.

다음 테스트를 수행한다.

- 승인된 Channel A Artifact
- 정상적으로 생성되고 서명되었으나 현재 Application Context에는 승인되지 않은 Channel B Artifact
- 무결성 검증에 실패하는 테스트 Artifact
- 유효하지 않은 서명
- 승인되지 않은 Revision
- 잘못된 Application 또는 Namespace Context

모든 테스트는 프로젝트 전용 테스트 Artifact를 사용한다.

특히 Channel A와 Channel B는 모두 정상적인 Fabric Channel 객체임을 확인한다.

객체 유형 검증만으로는 Channel Context의 일치 여부를 보장할 수 없다는 점을 실험으로 검증한다.

### Phase 4 Acceptance Criteria

- 정상적으로 승인된 Channel Artifact는 복원된다.
- 승인되지 않은 Context의 정상 객체는 D2에 의해 거부된다.
- Artifact 무결성 및 서명 검증 실패가 정상적으로 처리된다.
- 승인된 Revision 정책이 실제로 집행된다.
- 복원 이후 정상 Transaction은 의도한 Channel에서 수행된다.

### Deliverables

- `channelguard/integrity-verifier/`
- Channel Artifact Signer
- Channel Manifest Schema
- Trusted Context Policy
- Verification Tests
- `results/phase4_detail2_report.md`

---

# Phase 5. Detail 3 Implementation

## Kubernetes Security Controller

### Objective

Kubernetes 환경의 Client Pod 생성, 확장 및 재배포 과정에서 D1과 D2에 필요한 보호 설정이 일관되게 적용되도록 한다.

## 5.1. Protection Policy

관리자가 제어하는 실험 Namespace를 보호 범위로 정의한다.

보호 정책에는 다음 정보를 포함한다.

- Target Namespace
- Approved Client Image
- Required JVM Filter Configuration
- Required Integrity Verification Policy
- Trusted Public Key Reference
- Approved Application Context
- Required Startup Configuration

가능한 경우 Client Image의 Digest를 고정한다.

로컬 테스트 Cluster의 이미지 배포 방식에서 Digest 고정에 제약이 존재한다면 실제 이미지 식별 및 불변성 확인 방식을 문서화한다.

일반적인 Label 설정만으로 보호 대상 여부를 임의로 변경할 수 있는 구조는 피한다.

## 5.2. Mutating Admission Webhook

Go 기반 Mutating Admission Webhook을 구현한다.

보호 대상 Client Pod에 다음 설정을 자동 적용한다.

- JVM Deserialization Policy
- Channel Integrity Policy
- Trusted Verification Key
- Approved Startup Configuration
- Read-only Policy Volume

이미 승인된 설정이 존재하면 불필요하게 중복 주입하지 않는다.

자동으로 수정할 수 없는 설정은 후속 Validation 단계에서 명확하게 처리한다.

## 5.3. Validating Admission Webhook

최종 Pod Specification을 검증한다.

검증 대상은 다음과 같다.

- 승인된 Client Image 사용 여부
- 필수 JVM 보호 설정 존재 여부
- Channel Integrity Policy 존재 여부
- 검증용 공개키 참조 여부
- 승인된 실행 설정 사용 여부
- 보호 정책의 읽기 전용 제공 여부

필수 조건을 만족하지 않는 Client Pod는 생성되지 않도록 한다.

Webhook의 적용 범위는 프로젝트 전용 Namespace로 한정한다.

실험 Namespace 내부에서 정책 검증 기능이 실패할 경우 보호되지 않은 대상 Pod가 허용되지 않도록 Fail-closed 동작을 검증한다.

다른 Namespace의 정상적인 작업에는 영향을 주지 않는다.

## 5.4. Runtime Startup Verification

Admission 단계에서 설정이 존재한다는 사실만으로 실제 보호 모듈이 동작한다고 가정하지 않는다.

Client Application의 시작 과정에서 다음을 확인한다.

- D1 초기화 성공
- 적용된 Deserialization Policy 식별
- D2 초기화 성공
- Channel Artifact 검증 성공
- 예상 Channel 복원 성공

모든 조건이 충족된 이후에만 Client Service를 시작하고 Ready 상태로 전환한다.

Readiness Probe에만 의존하지 않고 애플리케이션 자체에서 보호 기능이 초기화되기 전 서비스 요청을 처리하지 않도록 한다.

## 5.5. Lifecycle Tests

다음 테스트를 수행한다.

| Scenario | Expected Protection |
|---|---|
| Initial Deployment | 보호 정책 자동 적용 |
| Pod Recreation | 보호 정책 유지 |
| Scale-out | 신규 Pod에 보호 정책 적용 |
| Rolling Update | 새로운 Revision에도 보호 정책 적용 |
| Missing Protection Configuration | 자동 보완 또는 명확한 배포 거부 |
| Protection Initialization Failure | 서비스 시작 금지 |
| Webhook Unavailable | 실험 범위 내 Fail-closed |

Pod 재생성 및 Scale-out 자체가 보안 설정 누락을 발생시킨다고 가정하지 않는다.

정상적으로 구성된 기존 Deployment Template에서는 보호 설정이 유지될 수 있다는 점을 Baseline에서도 확인한다.

### Phase 5 Acceptance Criteria

- 실제 Kubernetes Admission 과정에서 D3이 동작한다.
- 자동 주입된 설정을 사용하는 Pod에서 D1과 D2가 실제 실행된다.
- 필수 보호 설정이 누락된 상태가 자동으로 보완되거나 거부된다.
- 보호 기능 초기화에 실패한 Client가 서비스를 시작하지 않는다.
- Pod 재생성 및 Rolling Update 이후 정상 Transaction이 가능하다.

### Deliverables

- `channelguard/security-controller/`
- Mutating Admission Webhook
- Validating Admission Webhook
- Kubernetes Manifests
- Runtime Startup Verification
- Lifecycle Test Scripts
- `results/phase5_detail3_report.md`

---

# Phase 6. Evaluation

모든 평가에는 실제 측정값만 사용한다.

예상 결과를 측정 결과처럼 기록하거나 그래프를 임의로 생성하지 않는다.

## 6.1. Evaluation Baselines

다음 비교군을 구성한다.

| Configuration | D1 | D2 | D3 |
|---|---|---|---|
| B0. Original Fabric Client | No | No | No |
| B1. Native Kubernetes Security | No | No | No |
| B2. Deserialization Protection Only | Yes | No | No |
| B3. Integrity Protection Only | No | Yes | No |
| B4. Manual Runtime Protection | Yes | Yes | No |
| B5. Full ChannelGuard | Yes | Yes | Yes |

B1에는 Kubernetes의 일반적인 컨테이너 보안 설정을 적용한다.

B4는 D1과 D2를 정상적으로 수동 설정한 Client로 구성한다.

각 Evaluation에 필요한 비교군만 선택하여 사용한다.

## E1. Deserialization Protection Effectiveness

### Research Question

Can ChannelGuard enforce object-level deserialization policies in vulnerable blockchain clients?

### Compare

- B0
- B1
- B2

### Metrics

- Unauthorized Object Rejection Rate
- Normal Channel Restoration Success Rate
- False Rejection Rate
- Actual Filter Invocation Count

### Required Results

- 실제 SDK의 Baseline 동작
- D1 적용 이후 Filter Decision
- 정상 Channel 복원 및 Transaction 결과
- 테스트 유형별 성공 및 실패 여부

이 평가는 무해한 테스트 객체에 대한 정책 집행 효과를 측정한다. 실제 RCE 차단율로 표현하지 않는다.

## E2. Channel State Integrity

### Research Question

Can ChannelGuard ensure that only approved channel states are restored?

### Compare

- B0
- B2
- B3
- B4

### Metrics

- Unauthorized Restoration Rate
- Authorized Restoration Success Rate
- Expected Channel Agreement
- Expected Ledger State Agreement

핵심 실험은 정상적인 객체 유형을 가지고 있으나 현재 Application Context에 승인되지 않은 Channel Artifact에 대한 처리 결과이다.

Channel A와 Channel B의 실제 Ledger 상태를 활용하여 복원 이후 Transaction이 의도한 Channel에서 수행되는지를 확인한다.

## E3. Deployment Protection Coverage

### Research Question

Can ChannelGuard consistently enforce required protection across Kubernetes workload lifecycles?

### Compare

- B4
- B5

### Metrics

- Protection Coverage
- Automatically Protected Pod Count
- Rejected Non-compliant Pod Count
- Unprotected Service-serving Pod Count
- Deployment Success Rate
- Lifecycle Recovery Time

Protection Coverage는 실제 보호 기능이 확인된 실행 중인 대상 Pod 수를 전체 실행 중인 대상 Pod 수로 나누어 계산한다.

생성 요청이 거부된 Pod는 별도로 집계한다.

실행 중인 대상 Pod가 없는 경우 Coverage를 임의로 100%로 기록하지 않는다.

정상 배포 요청까지 과도하게 거부하는 방식으로 Coverage를 높이지 않았는지 Deployment Success Rate를 함께 확인한다.

## E4. Performance Overhead

### Research Question

What performance overhead does ChannelGuard introduce to blockchain client operations?

### Compare

- B0
- B2
- B3
- B4
- B5

### Metrics

1. Channel Restoration Latency
2. Signature Verification Latency
3. Deserialization Filtering Latency
4. Pod Admission Latency
5. Pod Startup Time
6. Transaction Latency (p50, p95, p99)
7. Transaction Throughput (TPS)
8. CPU Usage
9. Memory Usage

모든 비교군은 동일한 Fabric Network, Chaincode, Client Workload 및 가능한 한 동일한 Resource Configuration을 사용한다.

Warm-up과 실제 측정을 분리한다.

반복 측정을 수행하고 반복 횟수, 평균, 중앙값 및 분산 또는 표준편차를 기록한다.

오버헤드는 다음 방식으로 계산한다.

Latency Overhead (%) = (Protected Latency - Baseline Latency) / Baseline Latency × 100

Throughput Reduction (%) = (Baseline Throughput - Protected Throughput) / Baseline Throughput × 100

Baseline과 Protected 환경의 실험 조건이 다르거나 측정 실패가 발생했다면 해당 결과를 직접 비교하지 않는다.

### Required Figures

다음 그래프를 실제 Raw Data를 기반으로 생성한다.

- Figure E1. Deserialization Protection Effectiveness
- Figure E2. Channel State Verification Results
- Figure E3. Protection Coverage across Pod Lifecycles
- Figure E4. Channel Restoration Latency
- Figure E5. Pod Startup Overhead
- Figure E6. Transaction Latency and Throughput
- Figure E7. CPU and Memory Overhead

그래프 생성에 사용된 CSV 또는 JSON 원본과 생성 스크립트를 함께 보존한다.

---

# 7. Related Work Verification

다음 선행연구를 공식 학회 페이지 및 공개 논문을 기반으로 조사한다.

1. Automatic Policy Synthesis and Enforcement for Protecting Untrusted Deserialization — NDSS 2024, DeseriGuard
2. Precise and Effective Gadget Chain Mining through Deserialization Guided Call Graph Construction — USENIX Security 2025, FLASH
3. in-toto: Providing farm-to-table guarantees for bits and bytes — USENIX Security 2019
4. Security Misconfigurations in Open Source Kubernetes Manifests: An Empirical Study — ACM TOSEM
5. Hyperledger Fabric: A Distributed Operating System for Permissioned Blockchains — EuroSys 2018

논문의 정확한 제목, 저자, 학회, 연도 및 공식 URL을 확인한다.

각 선행연구에 대해 다음 정보를 정리한다.

- Target Problem
- Core Mechanism
- Supported Environment
- Relationship to ChannelGuard
- Relevant Problem or Approach
- Differences from ChannelGuard

특히 DeseriGuard와 Java의 Native Serialization Filtering이 제공하는 기능을 정확히 구분한다.

ChannelGuard가 기존에 존재하지 않았던 역직렬화 방어 기술을 최초로 구현했다고 주장하지 않는다.

본 프로젝트의 차별점은 실제 Legacy Blockchain Client에서 다음 세 요소를 통합하는 것이다.

- Context-aware Deserialization Protection
- Verified Channel State Restoration
- Kubernetes Lifecycle-aware Enforcement

관련 연구의 지원 기능 및 한계는 실제 논문이 뒷받침하는 범위 내에서만 기술한다.

---

# 8. End-to-End Regression and Reproducibility

모든 Phase 구현 이후 전체 통합 테스트를 수행한다.

최소한 다음 흐름을 검증한다.

1. Kubernetes Fabric Network 시작
2. 승인된 Channel Artifact 생성
3. Channel Manifest 생성 및 서명
4. ChannelGuard 정책 준비
5. 보호된 Client Deployment
6. D1 및 D2 초기화
7. 정상 Channel 복원
8. 실제 Asset Creation 및 Query
9. 실제 Asset Transfer
10. Pod 재생성
11. Channel 재복원
12. 정상 Transaction 수행
13. 무해한 비인가 입력에 대한 정책 집행 확인
14. 보호 설정 누락에 대한 Admission 동작 확인

가능한 한 독립적인 재실행이 가능하도록 다음 스크립트를 제공한다.

```text
scripts/preflight.sh
scripts/setup_environment.sh
scripts/deploy_fabric.sh
scripts/build_client.sh
scripts/prepare_channel_artifacts.sh
scripts/deploy_channelguard.sh
scripts/run_baseline.sh
scripts/run_evaluation.sh
scripts/generate_figures.py
scripts/cleanup_project.sh
```

Cleanup 스크립트는 프로젝트가 직접 생성한 리소스만 명확하게 식별하고 정리하도록 구현한다.

기존 시스템의 다른 Kubernetes Resource나 Volume을 제거하지 않는다.

---

# 9. Final Deliverables

최종적으로 다음 문서를 작성한다.

## 9.1. PROJECT_STATUS.md

| Phase | Status | Acceptance Criteria | Verified Results | Remaining Issues |
|---|---|---|---|---|
| Phase 0 | | | | |
| Phase 1 | | | | |
| Phase 2 | | | | |
| Phase 3 | | | | |
| Phase 4 | | | | |
| Phase 5 | | | | |
| Phase 6 | | | | |

상태는 다음 중 하나로 표시한다.

- PASS
- PARTIAL
- FAIL
- BLOCKED
- NOT TESTED

## 9.2. Final Implementation Report

`results/final_implementation_report.md`

다음 내용을 포함한다.

- 실제 구현한 시스템 구조
- Problem–Approach–Detail 매핑
- 각 컴포넌트의 역할
- 주요 구현 파일 및 함수
- 사용한 Native Mechanism
- 수정한 기존 애플리케이션 코드 범위
- 자동화된 기능과 수동 설정이 필요한 기능
- 전체 실행 흐름
- 구현상의 한계

## 9.3. Final Evaluation Report

`results/final_evaluation_report.md`

다음 내용을 포함한다.

- Experimental Environment
- Baseline Configurations
- Test Scenarios
- Evaluation Methodology
- Actual Results
- Raw Data Paths
- Generated Figures
- Failed Tests
- Limitations
- Reproducibility Instructions

## 9.4. Presentation Summary

`docs/presentation_summary.md`

PPT 작성에 활용할 수 있도록 다음 순서로 핵심 내용을 정리한다.

1. Background
2. Motivating Example
3. Problem Statement 1
4. Problem Statement 2
5. Problem Statement 3
6. Scope and Threat Model
7. Approach 1
8. Approach 2
9. Approach 3
10. Overall Architecture
11. Detail 1
12. Detail 2
13. Detail 3
14. Experimental Environment
15. Evaluation 1
16. Evaluation 2
17. Evaluation 3
18. Performance Evaluation
19. Related Work
20. Conclusion

각 페이지에 사용할 영문 제목, 핵심 영문 Bullet, 실제 구현 결과 또는 관련 수치, 적절한 그림의 위치를 정리한다.

실제 측정되지 않은 수치는 삽입하지 않는다.

---

# 10. Final Success Criteria

프로젝트 전체 PASS는 다음 조건을 모두 충족한 경우에만 부여한다.

- 실제 Hyperledger Fabric Network가 Kubernetes에서 동작한다.
- 실제 Legacy Java SDK Client가 정상 Transaction을 수행한다.
- 공식 CVE의 원인과 실제 관련 SDK 경로가 확인된다.
- 무해한 입력을 이용한 Baseline SDK 동작 검증이 완료된다.
- D1이 실제 SDK의 역직렬화 과정에서 정책을 집행한다.
- D2가 Channel Artifact의 무결성 및 승인된 Context를 검증한다.
- D3가 실제 Kubernetes Admission 과정에서 동작한다.
- Pod 재생성 및 재배포 이후에도 보호 기능이 유지된다.
- 보호된 상태에서 정상 Blockchain Transaction이 성공한다.
- E1~E4의 실제 측정 결과가 존재한다.
- 실험 재현에 필요한 코드, 설정, 스크립트 및 로그가 보존된다.

다음 경우에는 전체 PASS로 판정하지 않는다.

- 실제 Fabric Network 없이 Mock 환경만 사용한 경우
- 정책 생성만 수행하고 실제 Runtime Enforcement를 확인하지 않은 경우
- Admission Webhook이 실제 Kubernetes에서 실행되지 않은 경우
- 정상 Transaction 검증이 누락된 경우
- 평가 결과를 예상값으로 채운 경우
- 핵심 구현을 문서 또는 Pseudocode로 대체한 경우

---

# 11. Execution Instructions

지금부터 Phase 0부터 Phase 6까지 순서대로 진행한다.

설계 문서를 작성하는 것에서 끝내지 말고, 현재 환경에서 실제로 수행 가능한 범위까지 코드 작성, 빌드, 배포, 실행 및 평가를 완료한다.

각 Phase 종료 시 Acceptance Criteria를 검증하고 PROJECT_STATUS.md를 갱신한다.

구현 문제가 발생하는 경우 공식 문서 및 실제 실행 로그를 바탕으로 원인을 분석한다. 필요한 범위에서 설계를 수정하되, 세 가지 Problem–Approach–Detail의 대응 관계와 프로젝트의 핵심 목표를 유지한다.

어떤 기능이 현재 환경에서 지원되지 않는다면 지원되지 않는 이유와 가능한 대안을 명확하게 기록한다. 실제 기능을 구현하지 않은 상태에서 성공으로 판정하지 않는다.

안전한 테스트 범위 내에서 확인할 수 있는 방어 기능을 우선적으로 완성한다.

최종 응답에서는 다음 항목을 요약한다.

1. Overall Verdict
2. Phase별 구현 완료 여부
3. 실제 구현한 ChannelGuard Components
4. Motivating Example Verification Results
5. E1~E4 Actual Results
6. Baseline 대비 개선 효과 및 오버헤드
7. 구현 및 평가 결과 파일 경로
8. 확인된 기술적 한계
9. 재현 방법

최종 목표는 실제 Kubernetes 환경에서 동작하고, 실제 Hyperledger Fabric Transaction을 유지하면서 세 가지 보호 기능을 검증할 수 있는 완성된 ChannelGuard Prototype이다.

Begin with Phase 0 and proceed with the implementation and evaluation.