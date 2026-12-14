# Implementation Plan

| 단계 / 체크포인트 | 작업 및 주요 파일 | 선행 조건 | 완료 조건 |
| --- | --- | --- | --- |
| Phase 0 / CP0 | `infra/kind`, `infra/audit`, `scripts`, 문서, Python 환경 | Docker·kind·GitHub | 전용 클러스터, 안전한 감사 Smoke, 설계, private 원격 동기화 |
| Phase 1 / CP1 | `blockchain/` DemoToken 및 배포, Anvil 매니페스트 | CP0 | RPC·체인 ID·배포 receipt·초기 잔액 확인 |
| Phase 2 / CP1 | `services/dapp-api`, `services/wallet-api`, 승인 DB, K8s 배포 | Phase 1 | 정상 조회·정상 출금·승인 해시·receipt 확인 |
| Phase 3 / CP2 | `attacks/`, 취약/정상 RBAC, Secret 접근, 직접 전송 | CP1 | SA 403/200, 감사 이벤트, 실제 100 TEST 이전 |
| Phase 4 / CP3 | `detector/collectors`, 표준 이벤트 스키마 | CP2 로그 | auditID 중복 제거, 승인/Transfer 수집·재시작 처리 |
| Phase 5 / CP3 | `detector/rules`, K01/K02/B01/X01, B0/B1/B2/P | Phase 4 | 정상·공격 단위 검증과 경보 근거 |
| Phase 6 / CP4 | `scenarios/`, `evaluation/`, 반복 실험 | CP3 | 에피소드 혼동행렬·지표·FP/FN·지연 분석 |
| Phase 7 / CP5 | D1 토큰 미마운트, D2 최소 RBAC, 선택 D3/D4 | CP4 | 공격 차단과 정상 기능 회귀 |
| Phase 8 / CP5 | README, 보고서, 발표 자료·시연 영상 | CP4/5 | 재현 절차와 제출물 정리 |

일정: 11/26 Phase 0, 11/27 Phase 1~3, 11/28 Phase 4~6, 11/29 Phase 7~8 (KST). 각 체크포인트에서 `make check`, 단계별 실제 통합 검증, staged 비밀 검사 후 `main`에 Commit·Push한다. 원본 PBL `install.sh`는 실행하지 않는다.
