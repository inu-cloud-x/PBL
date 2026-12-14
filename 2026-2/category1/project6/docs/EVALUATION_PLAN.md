# Evaluation Plan

## 실제 실행 프로토콜

`make evaluate-smoke`는 12종을 각 1회 새로 실행하고 결과에 추가한다. `make evaluate`는 12종을 각 3회 새 체인으로 더 실행한다. 최초 Smoke, 세 반복, 마지막 Smoke를 합쳐 각 5회·총 60회를 목표로 한다. `make report`만 저장된 비밀 제거 요약을 재계산한다. 원시 감사/승인/체인 정규화 JSONL과 경보는 Git 제외 `.runtime/episodes/<UUID>/{events,alerts}.jsonl`에, 정답은 `.runtime/ground_truth/<UUID>/ground_truth.json`, 에피소드 평가 결과는 `.runtime/metrics/<UUID>/metrics.json`에 둔다. 수집 실패 시 다음 reset은 진행하지 않는다. `VALID`만 confusion matrix에 포함하고 실패 상태는 별도 계수한다. 고정 규칙은 K02 60초/5회, B01 30초, X01 10분(블록 초 정밀도 허용 1초)이다. N6은 체인 수집 후 실제 2초를 기다려 승인 DB를 읽고 수집 시각 차이를 확인한다. 오프라인 일괄 판단이므로 실시간 탐지 지연은 미측정으로 보고한다.

평가 단위는 개별 로그가 아닌 독립 실행 에피소드다. N1~N6은 음성, A1~A6은 양성으로 정의한다. 한 에피소드에 하나라도 해당 구성의 관련 경보가 있으면 양성 판정하며, 경보가 없으면 음성으로 본다. TP/FP/TN/FN은 이 판정으로 계산한다. X01 단독 성공 여부는 A4의 사건 연결 정확도로 별도 보고한다.

- Precision = TP/(TP+FP), Recall = TP/(TP+FN), F1 = 2PR/(P+R), FPR = FP/(FP+TN). 분모 0은 `undefined`로 표기한다.
- 탐지 지연은 사건의 첫 관련 시점과 경보 생성 시점 차이로 기록하며, 감사 단계와 체인 확정/유예시간을 분해한다.
- 각 시나리오 1회 Smoke 후 3~5회 반복. 목표 60 에피소드(12종×5), 제약 시 36(12종×3)으로 축소하고 명시한다.
- 개발 에피소드에서 K02 임계값과 B01 유예시간을 정하고 평가 전에 고정한다. 정답 라벨·시나리오 이름·실험 제어 이벤트를 탐지 입력에서 제거한다.
- 매 실행마다 chainId, genesis/실행 ID, 지갑 잔액, 승인 DB, Secret 및 감사 시간 범위를 초기화한다. raw 로그는 `.runtime`에 보관하고 Git에는 비밀 제거 요약만 남긴다.
- FP는 N3(합법 Secret), N4(반복 조회), N6(지연 승인)를 중심으로; FN은 A3/A5(Kubernetes 미관측), A4(상관창 이탈), A6(임계 미달)을 중심으로 분석한다.
- D1/D2 방어 평가는 탐지 정확도와 분리해 공격 성공 여부와 정상 기능 회귀를 확인한다. D3는 CNI의 실제 NetworkPolicy 집행 검증 시에만 효과를 주장한다.
