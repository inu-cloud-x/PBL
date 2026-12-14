# 발표 본표 — Baseline / PCS 룰 / PCS 룰 + 상관분석기

상관분석기 판정: 등급 SUSPICIOUS 이상, 윈도우 60s. 6개 구성 전체 비교는 `../summary.md` (부록).

## 표 1. 실행 단위 탐지 성능

| 구성 | TP | FP | FN | TN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|
| Baseline | 15 | 5 | 35 | 15 | 0.75 | 0.30 | 0.43 |
| PCS 룰 | 50 | 15 | 0 | 5 | 0.77 | 1.00 | 0.87 |
| PCS 룰 + 상관분석기 | 45 | 0 | 5 | 20 | 1.00 | 0.90 | 0.95 |

## 표 2. 시나리오별 탐지 (탐지된 실행 / 전체 실행)

| 시나리오 | 라벨 | Baseline | PCS 룰 | PCS 룰 + 상관분석기 | 상관분석 등급 |
|---|---|---|---|---|---|
| normal | normal | 0/5 | 5/5 | 0/5 | INFO |
| normal_2 | normal | 0/5 | 0/5 | 0/5 | INFO |
| normal_3 | normal | 5/5 | 5/5 | 0/5 | INFO |
| normal_4 | normal | 0/5 | 5/5 | 0/5 | INFO |
| abnormal_1 | attack | 5/5 | 5/5 | 5/5 | SUSPICIOUS |
| abnormal_2 | attack | 5/5 | 5/5 | 5/5 | SUSPICIOUS |
| abnormal_3 | attack | 5/5 | 5/5 | 5/5 | ATTACK |
| abnormal_4 | attack | 0/5 | 5/5 | 5/5 | SUSPICIOUS |
| abnormal_5 | attack | 0/5 | 5/5 | 5/5 | ATTACK |
| abnormal_6 | attack | 0/5 | 5/5 | 5/5 | SUSPICIOUS |
| abnormal_7 | attack | 0/5 | 5/5 | 5/5 | ATTACK |
| abnormal_chain | attack | 0/5 | 5/5 | 5/5 | ATTACK |
| heldout_1 [held-out] | attack | 0/5 | 5/5 | 5/5 | ATTACK |
| heldout_2 [held-out] | attack | 0/5 | 5/5 | 0/5 | INFO |

## 표 3. 실행당 평균 알림 수

상관분석기는 Pod 사건 단위로 센다.

| 시나리오 | 라벨 | Baseline | PCS 룰 | PCS 룰 + 상관분석기 |
|---|---|---|---|---|
| normal | normal | 0.0 | 2.0 | 0.0 |
| normal_2 | normal | 0.0 | 0.0 | 0.0 |
| normal_3 | normal | 1.0 | 5.0 | 0.0 |
| normal_4 | normal | 0.0 | 2.0 | 0.0 |
| abnormal_1 | attack | 2.0 | 8.0 | 1.0 |
| abnormal_2 | attack | 1.0 | 1.0 | 1.0 |
| abnormal_3 | attack | 2.0 | 4.0 | 1.0 |
| abnormal_4 | attack | 0.0 | 6.0 | 1.0 |
| abnormal_5 | attack | 0.0 | 9.0 | 1.0 |
| abnormal_6 | attack | 0.0 | 8.0 | 1.0 |
| abnormal_7 | attack | 0.0 | 2.0 | 1.0 |
| abnormal_chain | attack | 0.0 | 12.0 | 1.0 |
| heldout_1 [held-out] | attack | 0.0 | 10.0 | 1.0 |
| heldout_2 [held-out] | attack | 0.0 | 10.0 | 0.0 |

## 표 4. 설계 시 본 시나리오 vs 처음 본 시나리오 (held-out)

held-out 은 룰 동결 후 추가한 공격 시나리오다 (rules_freeze.txt).

| 구성 | seen Precision | seen Recall | seen F1 | held-out 탐지 | held-out Recall |
|---|---|---|---|---|---|
| Baseline | 0.75 | 0.38 | 0.50 | 0/10 | 0.00 |
| PCS 룰 | 0.73 | 1.00 | 0.84 | 10/10 | 1.00 |
| PCS 룰 + 상관분석기 | 1.00 | 1.00 | 1.00 | 5/10 | 0.50 |
