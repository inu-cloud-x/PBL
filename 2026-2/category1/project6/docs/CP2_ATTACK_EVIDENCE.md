# CP2 Attack Evidence — 해석 안내

실제 관측값은 [비밀 제거 JSON](../results/cp2-attack.json)에 있다. A1~A4는 `make test-attack`으로 전용 kind 클러스터와 로컬 Anvil에서만 실행했다. 각 에피소드 시작 전 체인·Wallet 승인 PVC·실험용 RBAC를 초기화했다. 실험용 테스트 키는 로컬 `.runtime`에 남고, 원본 Secret/JWT/감사 로그는 Git에 없다.

| 단계 | 요청 주체와 동작 | 검증 기준 |
| --- | --- | --- |
| A1 | 웹 Pod의 `web-sa` 토큰으로 `wallet/treasury-key` GET | HTTP 403와 `Metadata` 감사 이벤트 |
| A2 | 좁은 취약 RoleBinding 적용 뒤 같은 GET | HTTP 200와 `web-sa` 감사 이벤트; Secret 응답 본문 비출력 |
| A3 | 호스트의 사전 유출 테스트 키로 직접 100 TEST 전송 | 승인 레코드 0, receipt 1, Transfer 100, Treasury 1,000→900, Attacker 0→100 |
| A4 | 웹 Pod에서 SA 토큰으로 Secret 조회 뒤 키를 메모리에서 사용하여 직접 전송 | A2의 API 증거 + A3의 거래/승인 부재 증거 |

`kubectl exec`는 초기 코드 실행을 통제해 모의한 **관리자 이벤트**다. A4의 Secret 조회 이벤트는 별도 `system:serviceaccount:web:web-sa` 신원으로 기록된다. 두 이벤트의 주체를 혼동해서는 안 된다. A4에는 실제 RCE 개발이나 공개 블록체인 자금 이전이 없다. 조회 성공과 거래의 시간적 연관은 공격 스크립트 실행으로 재현한 경로의 증거이며 일반 환경의 인과관계 증명은 아니다.

Anvil을 독립 리셋해도 같은 키·nonce·거래 파라미터는 같은 transaction hash를 만들 수 있다. 따라서 JSON의 `chain_run_id`(genesis hash)와 시간 범위를 함께 사용해야 A3/A4를 별개 거래로 취급할 수 있다. 이 데이터의 `scenario` 라벨은 정답 기록이며 Phase 4 탐지 엔진 입력으로 전달하지 않는다.
