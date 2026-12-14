# KubeChainGuard

**Kubernetes 서비스 계정 오용과 블록체인 지갑의 승인 없는 토큰 이전을 두 계층의 증거로 분석한 로컬 PBL 실험.** 전용 kind 클러스터와 Anvil의 TEST 토큰만 사용했다. [최종 보고서](docs/FINAL_REPORT.md) · [발표 자료](presentation/KubeChainGuard.pptx) · [PDF](presentation/KubeChainGuard.pdf) · [시연 안내](docs/DEMO_RUNBOOK.md) · [발표 대본](docs/PRESENTATION_SCRIPT.md) · [제출 안내](docs/SUBMISSION_CHECKLIST.md)

## 1. Project Overview

`web` dApp, `wallet` 승인 API, `chain` Anvil/DemoToken을 Kubernetes에 배포했다. 웹 파드의 서비스 계정으로 wallet Secret을 조회하고, 실험용 Treasury 키로 Wallet API를 우회하는 경로를 재현했다. [감사·승인·Transfer 수집기](detector/collectors/live.py), [K01/K02/B01/X01 탐지기](detector/core.py), [평가 실행기](evaluation/run.py), [방어 실행기](defense/run.py)가 실제 데이터를 처리한다. 진행 기록은 [PROGRESS](docs/PROGRESS.md)에 있다.

## 2. Problem Statement & Need

Kubernetes Audit만으로는 토큰 이전을 확인할 수 없고, 체인 Transfer만으로는 업무 승인을 확인할 수 없다. 이 프로젝트는 API 접근 주체, Wallet 승인 해시, 성공 receipt와 Transfer를 독립적으로 관측해 비교했다. 질문과 판단 범위는 [최종 보고서](docs/FINAL_REPORT.md)에 있다.

## 3. Real-World Incident

[Unit 42의 2025년 거래소 사례](https://unit42.paloaltonetworks.com/modern-kubernetes-threats/)는 개발자 클라우드 세션, 악성 파드, 높은 권한의 서비스 계정 토큰, Kubernetes API Secret 열거와 금융 백엔드 확장을 기술한다. **이 저장소의 Treasury Secret 개인키 획득과 직접 ERC-20 이전은 해당 사건의 재현이 아니라 별도 교육용 변형 PoC**다. 원본 [Practical Cloud Security PBL Category 3](https://github.com/cclab-inu/Practical-Cloud-Security-PBL/tree/main/category3)의 SA 실험도 참고했다.

## 4. Architecture

```mermaid
flowchart LR
  A[web dApp / web-sa] --> W[wallet API]
  W --> Q[(SQLite approvals)]
  W --> C[Anvil / DemoToken]
  A -. 취약 RBAC 실험 .-> S[wallet Treasury Secret]
  K[Kubernetes API] --> U[Metadata Audit]
  U --> D[K01 K02]
  Q --> B[B01]
  C --> B
  D --> X[X01]
  B --> X
```

Wallet은 관리자 승인된 정확한 거래 해시를 SQLite에 먼저 기록한다. dApp은 조회 전용이며 관리자 토큰이 없다. 감사 정책은 Secret 본문이 아닌 Metadata를 기록한다. 자세한 구조는 [ARCHITECTURE](docs/ARCHITECTURE.md)와 [배포 매니페스트](infra/k8s/apps.yaml)를 본다.

## 5. Threat Model

초기 웹 파드 코드 실행은 관리자 `kubectl exec`로 모의했다. 공격자는 지갑 관리자 승인 권한이 없으며, 취약 실험에서만 `web-sa`에 wallet Secret GET RoleBinding을 준다. 성공 판정은 승인 없는 100 TEST 이전의 성공 receipt·Transfer·잔액 변화다. 실제 RCE, 공개 체인, 자금, 운영 클러스터는 범위에 없다. [상세 위협 모델](docs/THREAT_MODEL.md)을 참조한다.

## 6. Attack Scenarios

| 시나리오 | 행위 | 관측 |
| --- | --- | --- |
| A1/A2 | 기본/취약 RBAC에서 웹 SA의 Secret GET | 403 / 200 Audit |
| A3/A5 | 사전 유출 키로 호스트에서 직접 서명 | 승인 0, 100 TEST 이전 |
| A4 | 파드 SA 토큰→Secret 조회→직접 서명 | K8s와 체인 양쪽 증거 |
| A6 | 반복 Secret 요청 | 요청 빈도와 거부 |

A3와 A5의 현재 계측 패턴은 같다. [CP2 실제 증거](docs/CP2_ATTACK_EVIDENCE.md)와 [12종 시나리오 정의](scenarios/README.md)를 참조한다.

## 7. Detection Rules

| 규칙 | 판단 근거 |
| --- | --- |
| K01 | wallet 보호 Secret에 대한 비허용 Kubernetes API 접근 |
| K02 | 실험용 `web-sa`의 60초 내 5회 민감 리소스 요청 |
| B01 | Treasury 성공 Transfer와 정확히 일치하는 `confirmed` 승인 없음 |
| X01 | 같은 실험 에피소드·체인 실행·Treasury에서 Secret 접근 성공과 무승인 이전 연결 |

B0는 Audit K01/K02, B1은 승인+체인 B01, B2는 합집합, P는 B2에 X01 관계를 추가한다. B0는 [Falco k8saudit 공개 규칙](https://github.com/falcosecurity/plugins/blob/main/plugins/k8saudit/rules/k8s_audit_rules.yaml)을 참고한 **자체 구현**이며 Falco 자체를 실행하지 않았다. [설계와 CP5 확장 구분](docs/DETECTION_DESIGN.md)을 참조한다.

## 8. Experiment Matrix

정상 N1~N6과 공격 A1~A6을 각각 5회 독립 체인에서 실행했다. 매회 승인 DB를 초기화하고 새 UUID를 부여했으며 다음 reset 전에 감사·승인·체인 근거를 수집했다. 탐지 입력에는 시나리오/정답을 넣지 않았다. [실험 행렬](docs/EXPERIMENT_MATRIX.md)과 [평가 절차](docs/EVALUATION_PLAN.md)에 세부 조건이 있다.

## 9. Evaluation Results

| 구성 | TP | FP | TN | FN | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| B0 | 20 | 0 | 30 | 10 | 1.000 | 0.667 | 0.800 |
| B1 | 15 | 0 | 30 | 15 | 1.000 | 0.500 | 0.667 |
| B2 | 30 | 0 | 30 | 0 | 1.000 | 1.000 | 1.000 |
| P | 30 | 0 | 30 | 0 | 1.000 | 1.000 | 1.000 |

60/60 유효 로컬 에피소드에서 X01은 A4 5/5를 연결했고 잘못된 연결은 0이었다. **P와 B2의 이진 지표는 같다.** P의 추가 가치는 사건 연결 근거다. [CP4 상세](docs/CP4_EVALUATION.md) · [집계 JSON](results/cp4-summary.json) · [CSV](results/cp4-episodes.csv)

## 10. Defense Validation

D0 취약 기준선, D1 SA 토큰 투영 차단, D2 RBAC 최소 권한, D1+D2, 기유출 키 조건을 각각 3회 새로 검증했다(15/15 VALID). D1/D2/통합은 웹 파드 경로의 신규 무단 이전 0/3, D0와 기유출 키는 3/3이었다. 모든 조건의 정상 관리자 출금은 3/3 성공했고 웹 파드의 무권한 Wallet 출금은 HTTP 401이었다. **기유출 키의 직접 서명은 D1/D2의 보호 범위 밖이다.** [CP5 방어 보고서](docs/CP5_DEFENSE_EVALUATION.md) · [방어 JSON](results/cp5-defense-summary.json) · [방어 CSV](results/cp5-defense.csv)

## 11. Limitations

X01의 `episode_id`는 실험 제어기가 부여한다. 운영 환경의 사건 분할 능력을 입증하지 않는다. K01/K02는 알려진 신원·보호 자원에 맞춰졌고, CP5 K01 LIST/WATCH 확장은 CP4 지표에 소급 반영하지 않았다. B01은 수집 완료를 전제한다. N6의 약 2.14초는 승인 **수집 지연**이지 실시간 경보 지연이 아니다. 블록 재조직, 고부하, 다수 지갑, 미지 공격자는 평가하지 않았다. 테스트용 관리자 Bearer 토큰은 운영 IAM이 아니다. 60회의 100% 수치를 일반 성능으로 확대 해석하지 않는다.

## 12. Reproduction Guide

Ubuntu VM에 Docker, kind, kubectl, `uv`, Git과 프로젝트 이미지/네트워크 접근이 필요하다. 처음 실행은 **전용** 클러스터가 없는 환경에서만 진행한다. [설치 스크립트](scripts/setup-cluster.sh)는 이름이 이미 있으면 재생성을 거부하며 다른 kind 클러스터를 삭제하지 않는다.

```bash
uv sync --python /usr/bin/python3 --extra dev --locked
make preflight
make setup-cluster        # kubechainguard 클러스터가 아직 없을 때만
make smoke
make chain-deploy
make app-deploy
make check
make test-chain
make verify-final
```

`make test-chain`, `make check`, `make verify-final`은 기존 체인/결과를 초기화하지 않는다. `make report`는 CP4 요약을 저장 데이터에서 **재계산**하며 실험을 실행하지 않는다. `make report-defense`도 CP5 요약만 재계산한다.

**주의 — 다음 명령은 전용 `kubechainguard`의 Anvil 및 Wallet 승인 PVC를 초기화하거나 새 결과를 추가한다.** 보관 중인 CP4/CP5 결과를 유지하려면 별도 복제본에서 실행한다. `make test-normal`과 `make test-attack`은 기존 CP1/CP2 요약 파일을 갱신할 수 있다. 공격 모드는 웹 SA 토큰과 취약 RBAC를 일시 활성화하며 종료 후 기본 방어 상태로 복원한다.

```bash
make reset-lab
make test-normal
make test-attack
make test-detection-integration
make evaluate-smoke      # 새 12 에피소드를 CP4 결과에 추가
make evaluate            # 새 36 에피소드를 CP4 결과에 추가
make test-defense        # 새 5 방어 에피소드를 CP5 결과에 추가
```

비밀 키·JWT·kubeconfig·감사 원본·SQLite는 `.runtime/` 및 전용 PVC에만 둔다. Git에는 비밀 제거 요약을 보관한다. 저장소는 Private 상태다. 제출자가 GitHub에서 직접 검토해야 한다면 소유자가 해당 GitHub 계정을 collaborator로 초대해야 한다. Public 전환이나 외부 시트/제출 시스템 업로드는 수행하지 않았다.

## 13. References

- [Unit 42, *Understanding Current Threats to Kubernetes Environments*](https://unit42.paloaltonetworks.com/modern-kubernetes-threats/)
- [Kubernetes Service Accounts](https://kubernetes.io/docs/concepts/security/service-accounts/), [RBAC](https://kubernetes.io/docs/reference/access-authn-authz/rbac/), [Audit](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/), [Security Checklist](https://kubernetes.io/docs/concepts/security/security-checklist/)
- [Falco k8saudit public rules](https://github.com/falcosecurity/plugins/blob/main/plugins/k8saudit/rules/k8s_audit_rules.yaml)
- [Practical Cloud Security PBL Category 3](https://github.com/cclab-inu/Practical-Cloud-Security-PBL/tree/main/category3)
