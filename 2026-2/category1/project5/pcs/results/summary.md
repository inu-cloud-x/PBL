# PCS 평가 결과 요약

- 실행 수: 70 (공격 50, 정상 20)
- Falco 이벤트: 3750 (PBL 70, PCS 618, 기본 룰 3062)
- 상관분석기 윈도우: 60s, 실행 간 최소 간격: 66s
- 탐지 판정: 실행 구간(시작-1s ~ 종료+3s) 안에서 대상 Pod 에 경보가 1건 이상
- 'Falco 기본 룰셋' 판정에서 제외한 배경 소음 룰: `Redirect STDOUT/STDIN to Network Connection in Container` (3032건). busybox httpd 가 헬스체크를 받을 때마다 발생해 실행과 무관하게 계속 울린다.

## 1. 구성별 지표 (실행 단위)

| 구성 | TP | FP | FN | TN | Precision | Recall | F1 | FPR |
|---|---|---|---|---|---|---|---|---|
| Baseline (PBL 6룰) | 15 | 5 | 35 | 15 | 0.75 | 0.30 | 0.43 | 0.25 |
| Falco 기본 룰셋 (참고) | 10 | 5 | 40 | 15 | 0.67 | 0.20 | 0.31 | 0.25 |
| PCS L1 only (lineage 제거) | 50 | 20 | 0 | 0 | 0.71 | 1.00 | 0.83 | 1.00 |
| PCS Rules (L1+L2) | 50 | 15 | 0 | 5 | 0.77 | 1.00 | 0.87 | 0.75 |
| PCS + Correlator (≥SUSPICIOUS) | 45 | 0 | 5 | 20 | 1.00 | 0.90 | 0.95 | 0.00 |
| PCS + Correlator (ATTACK) | 25 | 0 | 25 | 20 | 1.00 | 0.50 | 0.67 | 0.00 |

## 1-1. 설계 시 본 시나리오 vs 처음 본 시나리오 (held-out)

held-out 은 PCS 룰을 동결(커밋, 해시는 rules_freeze.txt)한 뒤에 만든 공격 시나리오다. 공격만 있으므로 탐지율(Recall)만 의미가 있다.

| 구성 | seen TP | FP | FN | TN | Precision | Recall | F1 | held-out 탐지 | held-out Recall |
|---|---|---|---|---|---|---|---|---|---|
| Baseline (PBL 6룰) | 15 | 5 | 25 | 15 | 0.75 | 0.38 | 0.50 | 0/10 | 0.00 |
| Falco 기본 룰셋 (참고) | 10 | 5 | 30 | 15 | 0.67 | 0.25 | 0.36 | 0/10 | 0.00 |
| PCS L1 only (lineage 제거) | 40 | 20 | 0 | 0 | 0.67 | 1.00 | 0.80 | 10/10 | 1.00 |
| PCS Rules (L1+L2) | 40 | 15 | 0 | 5 | 0.73 | 1.00 | 0.84 | 10/10 | 1.00 |
| PCS + Correlator (≥SUSPICIOUS) | 40 | 0 | 0 | 20 | 1.00 | 1.00 | 1.00 | 5/10 | 0.50 |
| PCS + Correlator (ATTACK) | 20 | 0 | 20 | 20 | 1.00 | 0.50 | 0.67 | 5/10 | 0.50 |

## 2. 시나리오별 탐지 매트릭스 (탐지된 실행 / 전체 실행)

| 시나리오 | 라벨 | n | Baseline (PBL 6룰) | Falco 기본 룰셋 (참고) | PCS L1 only (lineage 제거) | PCS Rules (L1+L2) | PCS + Correlator (≥SUSPICIOUS) | PCS + Correlator (ATTACK) | 상관분석 등급(최빈) |
|---|---|---|---|---|---|---|---|---|---|
| normal | normal | 5 | 0/5 | 0/5 | 5/5 | 5/5 | 0/5 | 0/5 | INFO |
| normal_2 | normal | 5 | 0/5 | 0/5 | 5/5 | 0/5 | 0/5 | 0/5 | INFO |
| normal_3 | normal | 5 | 5/5 | 0/5 | 5/5 | 5/5 | 0/5 | 0/5 | INFO |
| normal_4 | normal | 5 | 0/5 | 5/5 | 5/5 | 5/5 | 0/5 | 0/5 | INFO |
| abnormal_1 | attack | 5 | 5/5 | 0/5 | 5/5 | 5/5 | 5/5 | 0/5 | SUSPICIOUS |
| abnormal_2 | attack | 5 | 5/5 | 0/5 | 5/5 | 5/5 | 5/5 | 0/5 | SUSPICIOUS |
| abnormal_3 | attack | 5 | 5/5 | 0/5 | 5/5 | 5/5 | 5/5 | 5/5 | ATTACK |
| abnormal_4 | attack | 5 | 0/5 | 0/5 | 5/5 | 5/5 | 5/5 | 0/5 | SUSPICIOUS |
| abnormal_5 | attack | 5 | 0/5 | 5/5 | 5/5 | 5/5 | 5/5 | 5/5 | ATTACK |
| abnormal_6 | attack | 5 | 0/5 | 5/5 | 5/5 | 5/5 | 5/5 | 0/5 | SUSPICIOUS |
| abnormal_7 | attack | 5 | 0/5 | 0/5 | 5/5 | 5/5 | 5/5 | 5/5 | ATTACK |
| abnormal_chain | attack | 5 | 0/5 | 0/5 | 5/5 | 5/5 | 5/5 | 5/5 | ATTACK |
| heldout_1 [held-out] | attack | 5 | 0/5 | 0/5 | 5/5 | 5/5 | 5/5 | 5/5 | ATTACK |
| heldout_2 [held-out] | attack | 5 | 0/5 | 0/5 | 5/5 | 5/5 | 0/5 | 0/5 | INFO |

## 3. 실행당 평균 알림 수 (알림 피로도)

상관분석기는 Pod 사건 단위 1건으로 센다.

| 시나리오 | 라벨 | Baseline (PBL 6룰) | Falco 기본 룰셋 (참고) | PCS L1 only (lineage 제거) | PCS Rules (L1+L2) | PCS + Correlator (≥SUSPICIOUS) | PCS + Correlator (ATTACK) |
|---|---|---|---|---|---|---|---|
| normal | normal | 0.0 | 0.0 | 2.0 | 2.0 | 0.0 | 0.0 |
| normal_2 | normal | 0.0 | 0.0 | 5.8 | 0.0 | 0.0 | 0.0 |
| normal_3 | normal | 1.0 | 0.0 | 5.0 | 5.0 | 0.0 | 0.0 |
| normal_4 | normal | 0.0 | 3.0 | 2.0 | 2.0 | 0.0 | 0.0 |
| abnormal_1 | attack | 2.0 | 0.0 | 8.0 | 8.0 | 1.0 | 0.0 |
| abnormal_2 | attack | 1.0 | 0.0 | 1.0 | 1.0 | 1.0 | 0.0 |
| abnormal_3 | attack | 2.0 | 0.0 | 4.0 | 4.0 | 1.0 | 1.0 |
| abnormal_4 | attack | 0.0 | 0.0 | 6.0 | 6.0 | 1.0 | 0.0 |
| abnormal_5 | attack | 0.0 | 2.0 | 9.0 | 9.0 | 1.0 | 1.0 |
| abnormal_6 | attack | 0.0 | 1.0 | 8.0 | 8.0 | 1.0 | 0.0 |
| abnormal_7 | attack | 0.0 | 0.0 | 2.0 | 2.0 | 1.0 | 1.0 |
| abnormal_chain | attack | 0.0 | 0.0 | 12.0 | 12.0 | 1.0 | 1.0 |
| heldout_1 [held-out] | attack | 0.0 | 0.0 | 10.0 | 10.0 | 1.0 | 1.0 |
| heldout_2 [held-out] | attack | 0.0 | 0.0 | 10.0 | 10.0 | 0.0 | 0.0 |

## 4. 기본 룰이 공격을 '정상'으로 라벨링한 이벤트 수

| 시나리오 | PBL Normal * 이벤트 |
|---|---|
| abnormal_7 | 10 |

## 5. 상관분석 윈도우 민감도

runner GAP 보다 윈도우가 길면 이전 실행 이벤트가 섞여 정상 실행 점수가 오른다.

| window(s) | ≥SUS TP | FP | FN | F1 | ATTACK TP | FP | FN | F1 |
|---|---|---|---|---|---|---|---|---|
| 10 | 45 | 0 | 5 | 0.947 | 25 | 0 | 25 | 0.667 |
| 30 | 45 | 0 | 5 | 0.947 | 25 | 0 | 25 | 0.667 |
| 60 | 45 | 0 | 5 | 0.947 | 25 | 0 | 25 | 0.667 |
| 120 | 47 | 4 | 3 | 0.931 | 36 | 2 | 14 | 0.818 |
| 300 | 50 | 7 | 0 | 0.935 | 47 | 7 | 3 | 0.904 |
| 600 | 50 | 10 | 0 | 0.909 | 50 | 9 | 0 | 0.917 |

## 6. 시나리오별 룰 히트 (실행당 평균 이벤트)

| 시나리오 | 룰 | 이벤트/실행 |
|---|---|---|
| normal | PBL Normal Configuration Read | 2.0 |
| normal | PBL Normal Curl Health Check | 1.0 |
| normal | PBL Normal Temporary File Activity | 3.0 |
| normal | PCS Recon Command in App Container | 2.0 |
| normal | [stock] Redirect STDOUT/STDIN to Network Connection in Container | 3.2 |
| normal_2 | PCS Credential File Read by App | 5.8 |
| normal_3 | PBL OpenMetadata Environment Discovery | 1.0 |
| normal_3 | PCS Environment Discovery | 1.0 |
| normal_3 | PCS Recon Command in App Container | 4.0 |
| normal_3 | [stock] Redirect STDOUT/STDIN to Network Connection in Container | 3.6 |
| normal_4 | PCS Chmod in Writable Path | 1.0 |
| normal_4 | PCS Exec From Writable Path | 1.0 |
| normal_4 | [stock] Drop and execute new binary in container | 3.0 |
| normal_4 | [stock] Redirect STDOUT/STDIN to Network Connection in Container | 13.2 |
| abnormal_1 | PBL OpenMetadata Environment Discovery | 2.0 |
| abnormal_1 | PCS Credential Path Probing | 5.0 |
| abnormal_1 | PCS Credential Search | 1.0 |
| abnormal_1 | PCS Environment Discovery | 2.0 |
| abnormal_1 | [stock] Redirect STDOUT/STDIN to Network Connection in Container | 3.2 |
| abnormal_2 | PBL OpenMetadata ServiceAccount Token Access | 1.0 |
| abnormal_2 | PCS Credential File Read | 1.0 |
| abnormal_2 | [stock] Redirect STDOUT/STDIN to Network Connection in Container | 3.6 |
| abnormal_3 | PBL OpenMetadata Payload Execution | 2.0 |
| abnormal_3 | PCS Chmod in Writable Path | 1.0 |
| abnormal_3 | PCS Exec From Writable Path | 1.0 |
| abnormal_3 | PCS Recon Command in App Container | 2.0 |
| abnormal_3 | [stock] Redirect STDOUT/STDIN to Network Connection in Container | 3.6 |
| abnormal_4 | PCS Credential File Read | 6.0 |
| abnormal_4 | [stock] Redirect STDOUT/STDIN to Network Connection in Container | 13.2 |
| abnormal_5 | PCS Chmod in Writable Path | 2.0 |
| abnormal_5 | PCS Exec From Writable Path | 3.0 |
| abnormal_5 | PCS Recon Command in App Container | 4.0 |
| abnormal_5 | [stock] Drop and execute new binary in container | 1.0 |
| abnormal_5 | [stock] Execution from /dev/shm | 1.0 |
| abnormal_5 | [stock] Redirect STDOUT/STDIN to Network Connection in Container | 11.2 |
| abnormal_6 | PCS Credential Path Probing | 4.0 |
| abnormal_6 | PCS Credential Search | 1.0 |
| abnormal_6 | PCS Environment Discovery | 3.0 |
| abnormal_6 | [stock] Redirect STDOUT/STDIN to Network Connection in Container | 12.4 |
| abnormal_6 | [stock] Search Private Keys or Passwords | 1.0 |
| abnormal_7 | PBL Normal Curl Health Check | 1.0 |
| abnormal_7 | PBL Normal Temporary File Activity | 1.0 |
| abnormal_7 | PCS Credential File Read | 1.0 |
| abnormal_7 | PCS Environment Discovery | 1.0 |
| abnormal_7 | [stock] Redirect STDOUT/STDIN to Network Connection in Container | 5.2 |
| abnormal_chain | PCS Chmod in Writable Path | 1.0 |
| abnormal_chain | PCS Credential File Read | 1.0 |
| abnormal_chain | PCS Credential Path Probing | 4.0 |
| abnormal_chain | PCS Credential Search | 1.0 |
| abnormal_chain | PCS Environment Discovery | 1.0 |
| abnormal_chain | PCS Exec From Writable Path | 1.0 |
| abnormal_chain | PCS Recon Command in App Container | 3.0 |
| abnormal_chain | [stock] Redirect STDOUT/STDIN to Network Connection in Container | 13.2 |
| heldout_1 | PCS Credential File Read | 4.0 |
| heldout_1 | PCS Credential Path Probing | 4.0 |
| heldout_1 | PCS Environment Discovery | 2.0 |
| heldout_1 | [stock] Redirect STDOUT/STDIN to Network Connection in Container | 4.4 |
| heldout_2 | PCS Recon Command in App Container | 10.0 |
| heldout_2 | [stock] Redirect STDOUT/STDIN to Network Connection in Container | 8.0 |
