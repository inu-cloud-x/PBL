# KubeChainGuard — 최종 실험 보고서

작성일: 2026-11-26 UTC · 대상: 전용 로컬 kind/Anvil 테스트베드 · 결과 근거: [CP4 집계](../results/cp4-summary.json), [CP5 집계](../results/cp5-defense-summary.json)

## Abstract

KubeChainGuard는 Kubernetes에 호스팅한 실험용 블록체인 지갑에서 서비스 계정 자격증명 오용이 지갑 Secret 조회와 승인 없는 ERC-20 이전으로 이어지는 경로를 검증한다. 전용 kind 클러스터에 Anvil·DemoToken·dApp·Wallet API를 배포하고, Kubernetes Audit Metadata·Wallet 승인 SQLite·체인 Transfer/receipt를 별도 수집해 K01/K02/B01/X01 규칙을 적용했다. 탐지 평가에서는 정상 6종과 공격 6종을 각 5회 새 체인에서 실행해 60/60 유효 에피소드를 얻었다. B0(Audit) TP20/FN10, B1(승인+체인) TP15/FN15, B2(합집합) 및 P(상관관계) 모두 TP30/FP0/TN30/FN0이었다. P의 이진 지표는 B2와 같으며, X01은 A4 사건 연결 5/5와 잘못된 연결 0건을 제공했다. 별도 방어 평가 15회에서 토큰 투영 차단(D1) 또는 RBAC 최소 권한(D2)은 웹 파드 경로의 신규 무단 이전을 막았고, 기유출 Treasury 키의 직접 거래는 계속 가능했다. 이 수치는 통제된 로컬 시나리오의 관측이며 운영 환경 보안 성능의 보증이 아니다.

## Background

Kubernetes 서비스 계정은 파드에 API 자격증명을 제공하며, `automountServiceAccountToken: false`로 자동 투영을 끌 수 있다. 권한은 RBAC로 별도 제한해야 한다. 공식 [ServiceAccount 설명](https://kubernetes.io/docs/concepts/security/service-accounts/)과 [보안 체크리스트](https://kubernetes.io/docs/concepts/security/security-checklist/)는 불필요한 토큰 마운트와 광범위한 Secret 권한을 줄일 것을 권고한다. 블록체인 거래의 성공 여부만으로 업무 승인 여부는 알 수 없고, Kubernetes 감사 기록만으로 토큰 이전 여부도 알 수 없다. 이 관측 공백을 서로 다른 소스의 근거로 검토했다.

## Incident Analysis

[Unit 42의 Kubernetes 위협 보고서](https://unit42.paloaltonetworks.com/modern-kubernetes-threats/)는 2025년 한 암호화폐 거래소 침해에서 개발자 클라우드 세션 악용, 악성 파드 배포, 높은 권한의 관리 서비스 계정 토큰 노출, Kubernetes API를 통한 Secret 열거·파드 조작, 금융 백엔드로의 확장을 기술한다. 이 보고서가 **우리의 Treasury Secret 개인키 유출 또는 ERC-20 직접 이전 경로를 관찰했다는 뜻은 아니다.** 본 프로젝트의 Secret GET→실험용 키→직접 TEST 이전은 해당 신원 오용 위험에서 영감을 얻은 별도 로컬 PoC다. 원본 [Practical Cloud Security PBL Category 3](https://github.com/cclab-inu/Practical-Cloud-Security-PBL/tree/main/category3)는 저권한 SA API 접근 실험의 교육적 출발점이며, 여기서는 지갑/체인 계층을 추가했다.

## Problem Statement

연구 질문은 세 가지다. (RQ1) 서비스 계정·리소스·응답 상태로 Kubernetes Secret 접근을 구분할 수 있는가? (RQ2) 승인 기록과 성공한 Transfer/receipt를 결합해 Audit 단독의 무단 이전 관측 공백을 메울 수 있는가? (RQ3) 동일 입력의 단순 경보 합집합에 비해 교차 계층 상관관계가 추가 사건 맥락을 주는가? RQ3는 Precision/Recall 상승을 전제하지 않는다.

## Threat Model

공격자는 전용 실험의 웹 파드에서 코드를 실행할 수 있다고 **가정**한다. 이 초기 상태는 관리자 `kubectl exec`로 통제해 모의하며 실제 RCE 취약점을 개발하지 않았다. 기본 웹 SA에는 wallet Secret 권한이 없고 지갑 관리자 승인 토큰도 없다. 취약 분기에서는 wallet 네임스페이스의 좁은 실험용 RoleBinding이 `treasury-key` GET을 허용한다. 보호 자산은 로컬 Treasury 개인키·1,000 TEST·승인 DB다. 공격 성공은 Secret 접근만으로 선언하지 않고 승인 없는 100 TEST 이전의 receipt 성공, Transfer, Treasury/Attacker 잔액 변화로 판정한다. 공개 체인·실제 자산·운영 클러스터는 범위 밖이다. [위협 모델](THREAT_MODEL.md)에 신뢰 경계를 정리했다.

## System Architecture

```mermaid
flowchart LR
  A[web dApp / web-sa] --> W[wallet API / wallet-sa]
  W --> Q[(SQLite approvals)]
  W --> C[Anvil / DemoToken]
  A -. 취약 실험 RBAC .-> S[wallet Treasury Secret]
  K[Kubernetes API] --> U[Metadata Audit]
  U --> D[K01 K02]
  Q --> B[B01]
  C --> B
  D --> X[X01 correlation]
  B --> X
```

dApp은 조회 API만 제공한다. Wallet의 `/withdraw`는 별도 실험용 관리자 Bearer 토큰을 요구하고, 정확한 서명 거래 해시를 SQLite에 먼저 기록한 뒤 브로드캐스트한다. Anvil chainId는 31337이다. 감사 정책은 `Metadata`라 Secret 요청/응답 본문을 기록하지 않는다. 현재 구현은 단일 호스트 수집기이며 온라인 상시 탐지 서비스가 아니다. [구현 구조](ARCHITECTURE.md), [정상 경계](../services/wallet-api/app.py), [수집기](../detector/collectors/live.py)를 참조한다.

## Attack Implementation

A1은 기본 RBAC의 `web-sa` Secret GET 403, A2는 취약 RoleBinding에서 200이다. A3/A5는 사전 유출됐다고 가정한 로컬 테스트 키를 호스트에서 사용해 승인 없이 100 TEST를 이전한다. A4는 웹 파드 안에서 투영된 SA 토큰으로 Secret을 읽은 뒤 Wallet API를 우회해 같은 이전을 한다. A6는 반복 Secret 조회다. A3와 A5는 현재 계측에서 동일한 관측 패턴으로 나타나므로 다른 탐지 유형으로 주장하지 않는다. 실제 RCE나 외부 자금 접근은 수행하지 않았다. [공격 증거](CP2_ATTACK_EVIDENCE.md), [시나리오 정의](../scenarios/README.md), [PoC 코드](../attacks/pod_attack.py)를 참조한다.

## Detection Design

K01은 비허용 신원의 wallet Secret 접근을, K02는 `web-sa`의 60초 내 5회 민감 리소스 요청을 탐지한다. B01은 성공 receipt와 Treasury 출발 Transfer에 대해 `confirmed` 승인행의 chainId, `chain_execution_id`, 계약, 정확한 txHash, Treasury, 수신자, 금액을 비교한다. 승인 발생 시각과 블록 시각, 늦게 수집된 승인 관측 시각에 30초 일치 조건을 둔다. X01은 성공한 K01과 B01이 같은 Treasury·실험 `episode_id`·체인 UUID에 있고 10분 이내일 때 관계를 만든다. 이 관계는 인과관계 증명이 아니다. CP4 이후 K01의 이름 없는 Secret LIST/WATCH 누락을 수정했으며 **CP4의 60회 수치는 수정 전 고정 규칙으로 산출**됐다. 수정 후 원본 60개를 재생한 경보 건수 차이는 0이지만 LIST/WATCH 통합 성능은 새로 측정하지 않았다.

B0는 Audit K01/K02, B1은 승인+체인 B01, B2는 단순 합집합, P는 B2 입력과 경보를 유지하고 X01을 추가한다. B0는 [Falco k8saudit 공개 규칙](https://github.com/falcosecurity/plugins/blob/main/plugins/k8saudit/rules/k8s_audit_rules.yaml)을 참고한 **자체 구현**이며 Falco 자체를 실행하지 않았다. [설계 문서](DETECTION_DESIGN.md)와 [규칙 코드](../detector/core.py)에 세부 비교를 기록했다.

## Experimental Setup

Ubuntu VM의 전용 단일 노드 kind v1.32.2, Anvil chainId 31337, DemoToken 1,000 TEST를 사용했다. `.runtime/kubeconfig`는 별도 보관했고 기존 `sregym-lab`을 건드리지 않았다. 매 에피소드마다 전용 체인과 승인 PVC를 초기화하고 독립 `episode_id`와 `chain_execution_id` UUID를 부여했다. 감사·승인·Transfer/receipt를 다음 reset 전에 수집했다. Ground Truth는 이벤트 입력과 별도 저장했다. 각 에피소드는 VALID/INVALID/실패로 구분했으며 최종 탐지 60회와 방어 15회는 모두 VALID였다. 원시 감사/키/JWT/SQLite는 Git에 없다. [실험 계획](EVALUATION_PLAN.md), [환경 기록](ENVIRONMENT_AUDIT.md)을 참조한다.

## Detection Results

| 구성 | TP | FP | TN | FN | Precision | Recall | F1 | FPR |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| B0 | 20 | 0 | 30 | 10 | 1.0000 | 0.6667 | 0.8000 | 0.0000 |
| B1 | 15 | 0 | 30 | 15 | 1.0000 | 0.5000 | 0.6667 | 0.0000 |
| B2 | 30 | 0 | 30 | 0 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |
| P | 30 | 0 | 30 | 0 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |

12종을 각 5회 실행한 60/60 VALID의 에피소드 단위 이진 분류다. K01 40, K02 5, B01 15, X01 5건이었다. X01은 A4 기대 연결 5/5, 다른 시나리오의 잘못된 연결 0, 중복 연결 0이었다. P와 B2는 같은 입력과 기본 경보를 사용해 이진 결과가 같다. 추가 가치는 A4에서 Kubernetes Secret 접근과 무승인 거래를 연결한 설명 근거다. [CP4 상세](CP4_EVALUATION.md)와 [집계 JSON](../results/cp4-summary.json)에 계산 결과가 있다.

## Defense Results

| 조건 | 웹 SA 토큰 | Secret GET | 무승인 100 TEST | 정상 10 TEST 출금 |
| --- | --- | --- | --- | --- |
| D0 취약 | 있음 3/3 | 200, 감사 3/3 | 성공 3/3 | 성공 3/3 |
| D1 토큰 격리 | 없음 3/3 | API 요청 불가 | 0/3 | 성공 3/3 |
| D2 RBAC 최소 권한 | 있음 3/3 | 403, 감사 3/3 | 0/3 | 성공 3/3 |
| D1+D2 | 없음 3/3 | API 요청 불가 | 0/3 | 성공 3/3 |
| 기유출 키 | 없음 3/3 | 신규 조회 없음 | 성공 3/3 | 성공 3/3 |

D0 및 기유출 키에서는 receipt/Transfer 100 TEST와 Treasury 1,000→900, Attacker 0→100, 공격 승인 0건을 확인했다. D1/D2/통합에서는 공격 시 잔액이 유지됐다. 모든 조건의 정상 승인 10 TEST 출금은 SQLite 승인행·정확한 해시·receipt·Transfer·잔액 변화로 확인했고 웹 파드의 관리자 없는 Wallet 요청은 HTTP 401이었다. D1은 파드의 토큰 투영을 막았고 D2는 유효한 토큰의 Secret 권한을 거부했다. 기유출 Treasury 키의 서명 권한은 두 통제로 회수되지 않는다. [CP5 상세](CP5_DEFENSE_EVALUATION.md), [방어 집계](../results/cp5-defense-summary.json)를 참조한다.

## False Positives / False Negatives

최종 60회에서 B0의 FN 10건은 Kubernetes Secret 접근 없이 직접 전송한 A3/A5, B1의 FN 15건은 온체인 이전 없이 API 접근/열거만 한 A1/A2/A6이다. B2/P의 FP·FN은 이 데이터셋에서 0건이다. 정상 N3 관리자 Secret 조회, N4 반복 dApp HTTP 조회, N6 약 2.14초 지연 승인 수집은 오탐을 발생시키지 않았다. 최초 **개발** Smoke의 A4에서 블록 timestamp가 초 단위로 반올림돼 X01 한 번 미탐이 있었고, 1초 정밀도 허용 뒤 별도의 최종 60회를 실행했다. [개발 결과](../results/cp4-development.json)를 최종 집계에 포함하지 않았다.

## Limitations

- X01의 사건 분할은 실험 제어기의 `episode_id`와 체인 UUID에 의존한다. 운영 환경에는 이 ID가 자동으로 없으므로 별도 사건 분할 정책 없이는 같은 연결 정확도를 보장할 수 없다.
- K01/K02, 특히 K02는 알려진 `web-sa`와 wallet 보호 자원에 특화돼 있다. CP5의 K01 LIST/WATCH 확장은 실제 통합 공격률을 새로 평가하지 않았다.
- B01은 세 수집원의 완전성과 승인 관측 30초 조건을 전제한다. N6은 실제 수집 순서를 2.139~2.157초 늦춘 뒤 배치 분석한 사례이며 온라인 경보 유예 또는 탐지 지연 측정이 아니다.
- 블록 재조직·최종성, 유실·장시간 지연, 고부하, 다수 지갑, 다중 클러스터, 임의 미지 공격자는 평가하지 않았다.
- 단일 관리자 Bearer 토큰과 로컬 Treasury 파일은 운영용 IAM·HSM·KMS가 아니다. 이미 노출된 Treasury 키는 D1/D2로 무효화되지 않는다.
- 이 실험은 통제된 로컬 60+15 에피소드이며 일반적인 Precision/Recall 100%를 주장하지 않는다. 영상 녹화와 외부 제출은 이 저장소의 산출물 범위에 포함되지 않는다.

## Conclusion

서로 다른 관측원을 결합하면 Audit 단독과 체인 단독의 상이한 공백을 이 로컬 실험에서 메울 수 있었다. 동일 입력에서 P는 B2의 이진 분류를 개선하지 않았지만 A4의 접근과 이전을 연결하는 근거를 추가했다. 방어에서는 토큰 투영 차단과 최소 RBAC가 웹 파드의 신규 Secret 획득 경로를 끊었고 정상 지갑 출금은 유지됐다. 이미 유출된 키의 직접 서명은 남아 있으므로 운영 단계에서는 키 회수·교체와 거래 승인 통제가 필요하다.

## References

1. [Unit 42, *Understanding Current Threats to Kubernetes Environments*](https://unit42.paloaltonetworks.com/modern-kubernetes-threats/).
2. [Kubernetes, Service Accounts](https://kubernetes.io/docs/concepts/security/service-accounts/), [RBAC Authorization](https://kubernetes.io/docs/reference/access-authn-authz/rbac/), [Audit](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/), [Security Checklist](https://kubernetes.io/docs/concepts/security/security-checklist/).
3. [Falco plugins, k8saudit public rules](https://github.com/falcosecurity/plugins/blob/main/plugins/k8saudit/rules/k8s_audit_rules.yaml).
4. [Practical Cloud Security PBL, Category 3](https://github.com/cclab-inu/Practical-Cloud-Security-PBL/tree/main/category3).
