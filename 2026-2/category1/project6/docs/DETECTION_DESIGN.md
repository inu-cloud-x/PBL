# Detection Design

## CP3 구현 (2026-11-26)

`detector/collectors/live.py`는 전용 kind의 Metadata 감사 기록, wallet Pod의 읽기 전용 SQLite 승인행, Anvil Receipt와 DemoToken Transfer를 수집한다. `evaluation/collect.py`는 다음 reset 전에 UUID 경로 `.runtime/episodes/<episode_id>/events.jsonl`에 기록한다. 정답은 별도 `.runtime/ground_truth/<episode_id>/ground_truth.json`에 있고 탐지기는 이를 열지 않는다. 사건 JSONL에는 `schema_version`, `event_id`, `source`, `event_time`, `observed_at`, `ingested_at`, `chain_execution_id`, `episode_id`, `collection_status`와 공개 가능한 소스별 필드가 있다. 승인 DB에는 실행 ID가 없으므로 PVC 초기화 후 같은 실행에서 수집할 때 부착한다. 이전 CP1/CP2 `chain_run_id`는 제네시스 해시라는 과거 의미를 유지한다. 새 `chain_execution_id`는 reset 때마다 UUID다.

K01은 `web-sa`의 보호 Secret 접근 403/200을, K02는 같은 SA의 wallet Secret/ConfigMap 요청 60초 내 5건을 탐지한다. 관리 `kubectl exec`와 관리자 Secret 조회는 K01이 아니다. B01은 Treasury 출발 성공 Receipt/Transfer에 대해 실행 UUID, chainId, 계약, 정확한 txHash, Treasury, 수신자, 금액, `confirmed` 승인이 30초 내 존재하는지 일괄 비교한다. `signed`, `broadcast`, `needs_reconciliation`은 확정 승인이 아니다. X01은 같은 실행·에피소드·Treasury에서 성공한 K01 다음 10분 이내의 B01만 연결한다. 두 창 모두 `event_time`을 사용한다. `observed_at`/`ingested_at`은 수집 순서 근거이며 실시간 탐지 지연 측정값이 아니다. 승인 수집 지연은 일괄 분석 시 모든 수집원이 완전해야 처리할 수 있다.

B01은 승인 `event_time`과 블록 `event_time`의 차이가 30초 이내이고, 승인 수집이 체인 수집보다 늦으면 그 `observed_at` 차이도 30초 이내인 경우만 일치로 인정한다. 승인 수집이 먼저였다면 음수 차이는 허용한다. 이는 저장된 배치를 분석하는 일치 기준이며 30초 동안 실시간 경보를 보류한 구현은 아니다.

B0는 Falco k8saudit의 공개 Secret GET 규칙을 참고해 **자체 재구현**한 K01/K02이며 Falco를 실행하지 않았다. B1은 B01, B2는 K01/K02/B01 단순 합집합, P는 동일 입력에서 X01을 더한다. 따라서 P와 B2의 에피소드 단위 이진 지표는 같을 수 있다. [Falco 공개 k8saudit 규칙](https://github.com/falcosecurity/plugins/blob/main/plugins/k8saudit/rules/k8s_audit_rules.yaml), [Kubernetes 감사 정책](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/)을 참고했다.

CP4 개발 Smoke에서 A4의 Secret 감사 시각이 `07:48:15.290263Z`, 해당 Anvil 블록 시각이 `07:48:15Z`로 기록되어 실제 호출 순서와 표기 순서가 0.29초 어긋났다. X01은 블록의 초 단위 정밀도만큼 최대 1초 역전을 허용한다. 이 수정 뒤 규칙을 고정하고 새 Smoke 및 반복 평가를 수행한다. 원래 개발 실행은 `results/cp4-development.json`으로 보존한다.

CP5에서 K01의 이름 없는 wallet Secret LIST/WATCH와 명시적 운영자 허용 신원을 처리했다. 이 코드는 CP4 평가 이후 변경됐다. CP4의 60개 기존 입력을 새 코드로 재생한 경보 건수 차이는 0이지만 새 LIST/WATCH 통합 성능은 미측정이다. K02는 여전히 실험용 `web-sa`와 보호 namespace에 맞춰져 있다. X01은 실험 제어기가 부여한 `episode_id`와 체인 재시작 UUID에 의존한다. 운영 환경에서는 독립 사건 분할 정책을 별도로 정의해야 한다. B01은 승인 수집 완료와 30초 내 관측을 전제하며, 이벤트 유실·장시간 지연·체인 재조직을 평가하지 않았다.

## 입력 스키마

- Kubernetes: `timestamp`, `auditID`, `stage`, `user.username`, `verb`, `objectRef.namespace/resource/name/subresource`, `responseStatus.code`. `auditID`와 최종 stage로 중복 제거. 본문 저장 금지.
- Approval: `approval_id`, `timestamp`, `chain_id`, `chain_run_id`(수집 시 genesis hash 부착), `token_contract`, `treasury_address`, `recipient`, `amount`, `transaction_hash`, `approval_status`, `authorized_principal`. 현재 CP1 SQLite에는 `chain_run_id` 열이 없으므로 Phase 4 수집기가 실행 메타데이터와 결합해야 한다.
- Chain: `chain_id`, `chain_run_id`(genesis hash), `block_number`, `transaction_hash`, `token_contract`, `from_address`, `to_address`, `amount`, `transaction_status`; receipt와 Transfer를 함께 확인.

## 규칙

- **K01**: 보호 Secret에 대한 허용되지 않은 서비스 계정의 `get/list/watch` 시도. 403과 200을 구분해 근거로 남긴다. N3의 승인 운영자는 예외.
- **K02**: 동일 신원·시간창의 Secret/리소스 열거·거부 횟수. 초기 후보 60초/5건, 개발 데이터로만 조정 후 평가 전 고정. N4를 대조군으로 둔다.
- **B01**: Treasury 출금 Transfer + 성공 receipt에 대해 정확한 chainId·chain_run_id·token·transaction hash를 가진 승인 기록이 유예시간 내 없으면 경보. 초기 유예시간 30초 후보. 재조직/중복/체인 리셋은 블록 해시와 체인 실행 ID로 분리한다. CP2에서 독립 실행 A3/A4의 transaction hash가 같았으므로 실행 ID가 필수다.
- **X01**: K01 성공 접근과 B01이 같은 Treasury에 관련되고 10분 이내이면 연결 경보. 관계는 시간상 정황이며 인과관계가 아니다. 403만 있는 A1은 X01 대상 아님.

## 비교 구성

| 구성 | 입력 | 결과 해석 |
| --- | --- | --- |
| B0 | Audit 기반 K01/K02; Falco 공개 규칙을 Phase 4에 확인 후 합리적 기준선 확정 | Kubernetes 행위만 관측 |
| B1 | 승인+온체인 B01 | 무승인 이전만 관측 |
| B2 | B0와 B1 경보의 단순 합집합 | 연결 근거 없이 탐지 범위 결합 |
| P | 신원·보호 자산·승인 해시·시각으로 X01 포함 | 사건 연결의 부가 맥락과 FP/FN 측정 |

B0와 P는 입력 정보량이 다르므로 전체 탐지율 차이를 상관 알고리즘의 우월성으로 해석하지 않는다. P와 B2의 동일 입력 비교에서 추가 맥락을 검토한다.
