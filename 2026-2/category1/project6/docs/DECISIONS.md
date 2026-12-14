# Decisions and Evidence

## D01 — 독립 kind 클러스터

2026-11-26. `sregym-lab`은 기존 다른 연구용 4개 노드 클러스터이며 현재 기본 kubeconfig context도 설정되지 않았다. 이를 변경하지 않고 단일 노드 `kubechainguard`를 신설했다. Docker API와 Kubernetes API는 루프백에만 노출한다. 단일 노드는 핵심 API/Secret/체인 실험에 충분하지만 다중 노드 네트워크 효과는 평가하지 못한다.

## D02 — PBL 원본에서 개념만 재사용

원본 [PBL 저장소](https://github.com/cclab-inu/Practical-Cloud-Security-PBL) commit `270bf2df9ae1eddfb26e8dc88cb92326c54a99a8`을 별도 임시 clone에서 읽었다. `README.md`는 3개 범주, `category3/README.md`는 저권한 SA의 조회·Secret 거부·Pod exec 거부·열거를 정의한다. `normal.sh`, `abnormal_1.sh`, `abnormal_2.sh`, `abnormal_3.sh`는 `kubectl create token`으로 **호스트에서** 토큰을 만들고 `kubectl --token`/`curl`로 API 요청을 모사한다. 실제 Pod 안의 SA 토큰 탈취나 Secret 획득은 하지 않는다. `workload/`는 `pbl-security` 네임스페이스에 busybox frontend/backend/db와 Cilium용 NetworkPolicy를 둔다. 원본 `install.sh`는 Docker·kind·Cilium·Falco까지 호스트/클러스터 구성을 바꾸므로 실행하지 않았다.

## D03 — 감사 정책을 Metadata로 제한

원본 `install.sh`의 Secret·RBAC 변경 규칙은 `RequestResponse`이며, Secret 생성/수정 본문 및 응답을 기록할 수 있다. 이 프로젝트는 모든 규칙을 `Metadata`로 설정하고 `RequestReceived`를 생략한다. `get/list/watch` Secret, ServiceAccount, RBAC, Pod/exec를 수집한다. [Kubernetes 공식 문서](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/)에 따르면 Metadata에는 요청/응답 본문이 없다. 실측 Smoke에서 Secret 조회의 `user`, `verb`, `objectRef`, `responseStatus`가 보이고 본문 sentinel은 감사 파일에 없었다. 원본 감사 정책과 로그는 복사·적용하지 않았다.

## D04 — 도구 범위와 버전

호스트 Docker 28.3.2, kind 0.33.0, kubectl 1.32.13을 그대로 사용한다. kind 0.33 공식 기본 이미지 1.37은 현재 kubectl과 큰 버전 차이가 있어 [공식 이미지 목록](https://github.com/kubernetes-sigs/kind/releases)에서 확인된 `kindest/node:v1.32.2` digest를 사용했다. 최초 지정 `v1.32.13` 태그는 존재하지 않아 실패했고 바로 교체했다. Python 3.10 표준 `venv`는 `ensurepip` 부재로 실패했고 sudo 권한이 없어 기존 `uv 0.13.3`으로 프로젝트 `.venv`를 구성했다. `uv.lock`으로 의존성 해석을 고정한다.

## D05 — 키·승인·탐지 경계

Treasury 키는 이후 로컬에서 무작위 생성해 Kubernetes Secret에만 저장하고 Anvil 기본 공개 키를 사용하지 않는다. 정상 출금은 정확한 transaction hash를 승인 레코드에 먼저 연결해 저장하고 브로드캐스트한다. B01은 hash·chainId·token 일치를 요구한다. B0/B1/B2/P의 입력 범위 차이를 별도로 보고한다. N6 지연 승인, A5 클러스터 외부 키 사용은 필수 반례다. 선택 D3는 kind 기본 CNI의 NetworkPolicy 강제를 보장하지 않으므로 현재 방어 주장 대상에서 제외한다.

## 남은 위험

호스트 감사 파일은 root:root 0600이며 일반 사용자 직접 읽기가 불가능하다. 전용 컨테이너 `docker exec`로만 읽는다. Docker 접근 권한 자체가 강력하므로 실험 VM 내에서만 사용한다. Audit Log의 사용자·URI는 민감한 활동 메타데이터이므로 `.runtime` 밖에 원본을 복사하거나 커밋하지 않는다.

## D06 — CP1 체인과 키

Foundry `1.5.1-stable` 이미지를 digest로 고정했다. 실제 CLI는 `--silent` 대신 `--quiet`를 제공하므로 Anvil에 `--quiet --accounts 0 --disable-console-log`를 적용했다. Pod 로그가 빈 상태임을 확인한 뒤 진행했다. Deployer/Treasury/Attacker는 `eth_account.Account.create()`의 독립 키이며 `.runtime/*.key`에 0600으로 저장한다. ETH는 전용 Anvil의 `anvil_setBalance`로만 공급한다. DemoToken 총 1,000 TEST는 생성자에서 Treasury에 발행한다. 외부 ERC-20 패키지를 내려받지 않도록 최소 ERC-20 구현과 Forge 테스트를 자체 포함했다.

## D07 — CP1 관리자 승인과 정확한 해시

실험 관리자 토큰은 `.runtime/admin.token` 및 wallet 네임스페이스의 별도 Secret에만 있다. `web-sa` 토큰은 Wallet 승인 권한이 아니다. Wallet SQLite의 PVC는 승인 레코드를 브로드캐스트 전에 commit한다. 중복 request ID는 같은 hash를 반환하거나 파라미터 변경 시 409로 거절한다. 방송/확정 실패는 재조정 상태로 남긴다. 이 단일 Bearer 토큰은 실험용이며 운영용 다중 승인·사용자 IAM·키 관리와 동등하지 않다.

## D08 — 재실행 범위

`make reset-lab`은 kubeconfig context와 Anvil 소유 라벨을 검사한 뒤 전용 Anvil Pod, wallet 승인 PVC, 프로젝트 취약 RBAC만 초기화한다. 로컬 테스트 키는 보존하고 다른 kind 클러스터·Docker 볼륨은 수정하지 않는다. 재시작 후 chain state와 ConfigMap을 다시 연결한다.

## D09 — CP2 취약 RBAC와 공격 실행 주체

기본 RBAC는 `web-sa`에 wallet Secret 읽기 권한을 주지 않는다. 취약 실험 매니페스트는 wallet 네임스페이스의 `treasury-key` 이름에 대한 `get` 하나만 허용한다. `kubectl exec`는 초기 웹 Pod 코드 실행을 모의하는 관리 행위이며, 실제 Secret GET은 Pod의 마운트 SA 토큰으로 수행한다. 감사 기록에서 `kubernetes-admin`의 `pods/exec`와 `system:serviceaccount:web:web-sa`의 `secrets/get`을 분리한다. A4의 키는 Pod 프로세스 메모리에서만 사용하며 출력·파일 저장을 하지 않는다. 취약 RoleBinding은 실험 후 삭제한다.

## D10 — 체인 실행 ID

독립 리셋 뒤에도 같은 Treasury 키, nonce, 주소와 금액을 쓰는 A3/A4 거래는 **동일 transaction hash**가 나올 수 있음을 실측했다. 두 거래는 서로 다른 로컬 체인 실행에서 각각 receipt 성공과 잔액 이전을 보였다. `results/cp2-attack.json`에 genesis hash를 `chain_run_id`로 기록하고, Phase 4 탐지기는 승인·거래 매칭에 이 ID를 포함해야 한다. 현재 Wallet SQLite에는 이 필드가 없어 수집 단계의 실행 메타데이터 결합이 필요하다.

## D11 — CP3 UUID, 승인 확정, 일괄 판단

2026-11-26. 기존 `chain_run_id`(genesis hash) 증거를 유지하면서 새 체인 배포마다 무작위 `chain_execution_id`를 부여한다. 승인 PVC가 리셋과 함께 삭제되므로 읽기 전용 수집 시 현재 실행 UUID를 부착한다. B01은 receipt 성공과 `confirmed` 승인만 인정한다. 수집이 모두 끝난 일괄 분석이며 실시간 확정·지연을 주장하지 않는다. N6은 실제 수집 순서를 지연시키지만 최종 판단은 수집 완료 후 수행한다. K02 60초/5건, B01 30초, X01 10분을 CP4 평가 전에 고정한다.

## D12 — 블록 초 단위 시간 정밀도

CP4 최초 개발 Smoke에서 A4의 실제 Secret 조회 뒤 이전 거래가 발생했으나 블록 timestamp는 초 단위, 감사 timestamp는 마이크로초 단위여서 X01의 엄격한 시간 순서 비교에서 미탐이 났다. 블록 시각이 감사 시각보다 최대 1초 이전인 경우까지 허용한다. 이 경계는 실제 사건 순서의 증명이 아니며 1초 이내의 모호성으로 기록한다. 수정 전 개발 12회 결과는 `results/cp4-development.json`으로 보존한다.

## D13 — 기본 보안 상태와 명시적 공격 실험 모드

CP5 이후 dApp Deployment의 `automountServiceAccountToken` 기본값은 `false`다. 취약 RBAC도 기본 상태에 없다. 공격 재현기만 전용 클러스터에서 파드 토큰을 명시적으로 켜고 실행 후 끈다. D1은 취약 RBAC를 유지한 채 토큰 투영을 끄고, D2는 토큰을 유지한 채 RBAC를 제거해 서로 다른 방어 경계를 검증했다. 기유출 키 직접 서명은 어느 방어에도 속하지 않는 잔여 위험이다.

## D14 — CP4 성능 동결과 CP5 K01 확장

CP4의 60개 결과 파일 SHA-256을 `defense/report.py`에 고정했다. CP5 K01은 이름 없는 wallet Secret LIST/WATCH와 비허용 신원을 다루지만 CP4의 원래 평가 수치는 소급 변경하지 않는다. 원본 이벤트 60개를 수정 코드로 재생했을 때 경보 건수 차이는 0; LIST/WATCH 실제 통합 평가와 운영 환경의 자동 에피소드 분할은 수행하지 않았다.
