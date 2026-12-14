# CP4 Live Evaluation — 2026-11-26 UTC

## 실행과 증거

전용 `kind-kubechainguard`/Anvil에서 N1~N6, A1~A6을 각각 5회 **새로 실행**했다(60/60 VALID, 0 INVALID/COLLECTION_FAILED/EXECUTION_FAILED). 매 실행에서 프로젝트 체인·승인 PVC를 리셋하고 초기 Treasury 1,000/Attacker 0 TEST와 배포 receipt를 확인했다. 독립적인 `episode_id` 및 `chain_execution_id` 60개를 확인했다. 감사·승인·Transfer/receipt를 다음 reset 전에 수집했다. 각 이벤트 입력에서 `scenario`, `ground_truth`, 원시 Secret 본문, 인증값이 없음을 검사했고 저장 경보를 현재 규칙으로 재계산한 불일치는 0건이다. 원본 이벤트/정답/경보/에피소드 지표는 Git 제외 `.runtime`에 분리 보관한다. Git에는 [에피소드 요약](../results/cp4-evaluation.json), [CSV](../results/cp4-episodes.csv), [집계 JSON](../results/cp4-summary.json)만 포함한다.

최초 개발 Smoke 12회는 A4의 X01 1회 미탐을 드러냈다. Anvil 블록 초 단위 시각이 감사 마이크로초 시각보다 표기상 0.29초 빨랐기 때문이다. 허용 오차를 1초로 고정하고 단위 테스트를 추가한 뒤 **새** 60회를 평가했다. 개발 실행은 [별도 기록](../results/cp4-development.json)으로 보존하며 아래 60회 통계에 넣지 않는다. 최종 60회에서 규칙/임계값을 바꾸지 않았다.

## 에피소드 단위 이진 분류

| 구성 | TP | FP | TN | FN | Precision | Recall | F1 | FPR |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| B0 (Kubernetes Audit 자체 재구현) | 20 | 0 | 30 | 10 | 1.0000 | 0.6667 | 0.8000 | 0.0000 |
| B1 (승인+체인) | 15 | 0 | 30 | 15 | 1.0000 | 0.5000 | 0.6667 | 0.0000 |
| B2 (단순 합집합) | 30 | 0 | 30 | 0 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |
| P (B2+X01 관계) | 30 | 0 | 30 | 0 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |

위 수치는 설계된 로컬 테스트 시나리오 60회에 한정된다. B0의 미탐 10건은 Kubernetes Secret 접근 기록이 없는 A3/A5 각 5건, B1의 미탐 15건은 토큰 이전이 없는 A1/A2/A6 각 5건이다. B2/P의 FP와 FN은 이 표본에서 0건이다. B0와 B1은 관측 소스가 다르므로 단독 탐지 범위 차이를 상관 알고리즘의 효과로 해석하지 않는다.

## 규칙과 사건 연결

K01 40건(A1/A2/A4 각 5건, A6 25건), K02 5건(A6), B01 15건(A3/A4/A5 각 5건), X01 5건(A4)이다. X01은 기대 연결 A4 5/5, 다른 시나리오와의 잘못된 연결 0, 중복 연결 0이다. 연결 Precision/Recall은 이 표본에서 모두 1.0이다. A4 한 에피소드에 K01·B01·X01 경보가 함께 남으므로 P가 사건 경보를 하나로 압축한 것은 아니다. P는 B2 경보를 모두 유지하며 동일 입력에 X01만 추가하므로 두 구성의 이진 지표가 같다. 추가 가치는 A4의 Secret 접근과 무승인 이전을 하나의 관계로 묶은 근거에 있다. 이 관계는 인과관계의 직접 증명이 아니다.

## 정상 반례와 시간

N2/N5는 `confirmed` 승인과 정확한 hash·수신자·금액의 receipt/Transfer가 일치해 B01 경보가 없었다. N3는 실제 `kubernetes-admin`의 Secret 이름 조회가 Audit에 기록됐지만 K01 대상은 아니었다. N1/N4의 dApp HTTP 잔액 조회는 Kubernetes API 감사 이벤트가 아니라 앱 요청이다. N6은 체인 이벤트 수집 뒤 승인 DB 수집을 실제 2초 지연시켰고 관측 시각 차이는 2.139~2.157초(5회)였다. 30초 유예 내에서 B01 오탐은 없었다.

`event_time`은 감사 stage/블록 시각, `observed_at`은 수집 시각이다. 결과는 모든 소스 수집 후 수행한 **오프라인 일괄 탐지**다. 실시간 경보 지연, 실제 키 유출 시각, 블록 최종성/재조직, 장시간 watch, 임의의 미지 계정, 운영망 부하에 대한 성능은 측정하지 않았다. A3와 A5는 이 로컬 위협 모델에서 같은 관측 패턴을 내므로 별도 탐지 유형으로 주장하지 않는다. B0는 [Falco k8saudit 공개 규칙](https://github.com/falcosecurity/plugins/blob/main/plugins/k8saudit/rules/k8s_audit_rules.yaml)을 참고한 자체 구현이며 Falco 자체를 실행하지 않았다.
