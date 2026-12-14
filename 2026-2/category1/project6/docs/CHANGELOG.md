# Changelog

## 2026-11-26 — CP5 최종 제출물

- 최종 보고서와 GitHub 첫 화면용 README에 실측 근거·사건 출처·재현 명령·해석 한계를 통합.
- 11장 편집 가능 PPTX, 렌더된 PDF·미리보기, 기록된 시연 카드, 발표 대본·시연 순서·제출 안내 추가.
- `make verify-final`에 CP4 원본 SHA, CP5 재계산, PDF 11쪽, README 링크, 전용 클러스터의 취약 Role/RoleBinding 부재와 SA get/list/watch 거부 확인 추가.

## 2026-11-26 — CP5 방어 검증

- dApp의 기본 SA 토큰 자동 마운트를 비활성화하고 공격 재현 시에만 명시적 실험 모드로 켜도록 변경.
- D0/D1/D2/D1+D2/기유출 키를 각 3회 새 체인에서 검증; 정상 출금·Wallet 401 회귀 포함.
- K01의 이름 없는 wallet Secret LIST/WATCH와 비허용 신원 처리를 보완하고 CP4 원본 결과를 동결.

## 2026-11-26 — CP4

- N1~N6/A1~A6을 각 5회 새 체인에서 평가하고 60개 에피소드 confusion matrix, 규칙별 경보, X01 관계 지표를 산출.
- 초기 개발 Smoke의 A4 X01 시각 정밀도 미탐을 수정하고 개발 기록을 최종 평가와 분리.
- N6 실제 승인 수집 지연, 에피소드 사전 상태·수집 완전성 검증, 이벤트·정답·경보·지표 분리 저장을 추가.
- `make evaluate-smoke`, `make evaluate`, `make report`와 평가 지표 테스트를 정리.

## 2026-11-26 — CP3

- 체인 초기화별 UUID와 분리된 실험 UUID, 감사·승인·체인 정규화 수집기 추가.
- K01/K02/B01/X01과 B0/B1/B2/P 일괄 탐지, 16개 규칙 단위 테스트 추가.
- 수집 실패 뒤 다음 reset이 시작되는 문제와 거래 해시 `0x` 표기 불일치를 통합 실행 중 발견해 수정.

## 2026-11-26 — CP0

- 전용 kind 단일 노드 구성과 Metadata 전용 Audit Policy 추가.
- chain/web/wallet namespace, 프로젝트 스크립트·Makefile·Python 개발 환경·GitHub Actions 기본 검사 추가.
- 원본 PBL Category 3 동작과 감사 정책 위험 분석, 공격·탐지·평가 설계 확정.
- 초기 이미지 태그 부재와 호스트 `venv` 부재를 각각 공식 kind 이미지 digest와 `uv`로 해결.
- Smoke Test가 임시 namespace 삭제 완료를 기다린 뒤 성공을 보고하도록 수정.
- Foundry 이미지 확인 중 발생한 기본 Anvil 개발 키 출력과 Phase 1의 무출력 실행 조치를 환경 기록에 추가.

## 2026-11-26 — CP1

- digest 고정 Anvil, 자체 DemoToken ERC-20 및 Forge 테스트, 독립 테스트 계정·ETH 공급·배포 자동화 추가.
- Kubernetes dApp/Wallet API, 관리자 Bearer 토큰, SQLite 승인 PVC와 hash-first 정상 출금 추가.
- 정상/무권한 요청 및 receipt·Transfer·잔액·승인 hash를 확인하는 통합 테스트와 전용 reset 명령 추가.
- 첫 통합 테스트에서 거래 hash 접두사 누락을 발견해 수정.

## 2026-11-26 — CP2

- 명시적으로 적용하는 wallet Secret `get` 취약 RBAC와 웹 Pod SA 토큰 기반 Secret 조회 helper 추가.
- A1/A2의 403/200 감사 이벤트, A3/A4의 독립 100 TEST 이전·receipt·Transfer·잔액·승인 부재 검증 자동화.
- 관리 `kubectl exec` 이벤트와 실제 `web-sa` Secret GET을 증거에서 분리하고, 실행 후 취약 권한을 제거.
- 체인 초기화 뒤 A3/A4의 동일 거래 hash 가능성을 발견해 `chain_run_id`를 결과·탐지 설계에 추가.
