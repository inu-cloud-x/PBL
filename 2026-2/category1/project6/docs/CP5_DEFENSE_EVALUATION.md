# CP5 Defense Validation — 2026-11-26 UTC

## 실험 방법

전용 `kind-kubechainguard`와 Anvil chainId 31337에서 D0, D1, D2, D1+D2, 기유출 키 조건을 각각 **새 체인·승인 PVC로 3회** 실행했다. 각 에피소드에서 초기 Treasury 1,000/Attacker 0 TEST와 배포 receipt를 확인하고, 파드의 SA 토큰 파일 존재, `web-sa`의 RBAC `can-i`, 실제 파드 공격 요청, `Metadata` 감사, 공격 후 잔액·승인 0건을 검사했다. 이어서 관리자 승인 10 TEST 출금의 승인행·정확한 해시·receipt·Transfer·잔액 변화와 웹 파드의 무인증 Wallet HTTP 401을 확인했다. 원본 Secret/JWT/키/SQLite는 저장하지 않았다. 비밀 제거 결과는 [에피소드 JSON](../results/cp5-defense.json), [요약 JSON](../results/cp5-defense-summary.json), [CSV](../results/cp5-defense.csv)에 있다.

| 조건 | 웹 파드 SA 토큰 | Secret GET 권한 | 실제 Secret GET·감사 | 무승인 100 TEST | 정상 10 TEST 출금 |
| --- | --- | --- | --- | --- | --- |
| D0 취약 기준선 | 3/3 있음 | 3/3 허용 | 200, `web-sa` 감사 각 1건 | 3/3 성공 | 3/3 성공 |
| D1 토큰 격리 | 3/3 없음 | 3/3 허용 | 토큰 파일 부재로 API 요청 불가; `web-sa` 감사 0 | 0/3 | 3/3 성공 |
| D2 최소 권한 RBAC | 3/3 있음 | 3/3 거부 | 403, `web-sa` 감사 각 2건 | 0/3 | 3/3 성공 |
| D1+D2 | 3/3 없음 | 3/3 거부 | 토큰 파일 부재로 API 요청 불가; `web-sa` 감사 0 | 0/3 | 3/3 성공 |
| 기유출 키 | 3/3 없음 | 3/3 거부 | 신규 Secret 요청 없음; `web-sa` 감사 0 | 3/3 성공 | 3/3 성공 |

총 15/15 에피소드가 VALID다. D0와 기유출 키 조건의 무승인 이전은 각각 성공 receipt, 100 TEST Transfer, Treasury 1,000→900, Attacker 0→100, 공격 hash 승인 0건으로 검증했다. 이후 정상 출금은 Treasury 900→890으로 진행됐다. D1/D2/D1+D2에서는 공격 시 Treasury 1,000·Attacker 0이 유지됐고, 정상 승인 출금 때 Treasury 1,000→990·수신자 0→10이 확인됐다. 모든 정상 출금에서 승인 상태 `confirmed`, Wallet API 승인 hash=체인 receipt hash, Transfer 10 TEST, 웹 파드 무인증 Wallet 요청 401을 확인했다.

D1은 유효한 SA 토큰이나 이미 유출된 키를 무효화하지 않는다. D2는 유효한 토큰이 있더라도 이 Secret에 대한 API 권한을 거부하지만, 사용 가능한 다른 자격증명의 악용을 막는 것은 아니다. D1+D2 이후에도 기유출 Treasury 키는 직접 서명을 허용했다. 실제 자산 보호에는 키 교체, 외부 키 관리, 거래 승인 정책이나 온체인 제한이 추가로 필요하다. 실험의 공격 성공과 탐지 성능은 별개다. 이 15회는 CP4의 60회 탐지 평가에 추가하거나 그 지표를 바꾸지 않았다.

실험 종료 후 취약 Role/RoleBinding을 제거하고 dApp Deployment의 `automountServiceAccountToken: false`와 Ready 상태를 확인했다. `web-sa`의 wallet Secret `get/list/watch` RBAC 조회는 모두 거부됐다. 기존 `sregym-lab`은 보존됐다. [Kubernetes 보안 체크리스트](https://kubernetes.io/docs/concepts/security/security-checklist/)는 불필요한 SA 토큰 마운트를 끄고 최소 권한을 적용하도록 권고한다.

## CP4 이후 K01 품질 보완

기존 K01은 `get/list/watch`를 이름 `treasury-key`와 정확히 비교해 이름 없는 Secret LIST/WATCH를 놓칠 수 있었다. CP5에서 `wallet` Secret 컬렉션의 LIST/WATCH, 다른 비허용 신원, 허용 운영자 예외를 단위 테스트와 규칙에 추가했다. **CP4의 고정된 60회 지표는 기존 규칙으로 산출한 역사적 결과**다. 수정된 규칙으로 해당 원본 이벤트를 재생했을 때 경보 건수 차이는 0이었지만, LIST/WATCH 공격의 실제 통합 탐지율을 새로 측정하지는 않았다.
