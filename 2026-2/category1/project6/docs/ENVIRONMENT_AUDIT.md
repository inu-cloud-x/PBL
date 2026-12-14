# Environment Audit — 2026-11-26 UTC

## 호스트와 도구 (실측)

| 항목 | 확인 결과 |
| --- | --- |
| 작업 경로 | `/home/cclab/kubechainguard`, 생성 전 `/home/cclab`은 Git 저장소 아님 |
| OS / kernel | Ubuntu 22.04.5 LTS, Linux 6.8.0-149-generic x86_64 |
| CPU / RAM / 디스크 | 8 논리 CPU, RAM 31 GiB (가용 약 24 GiB), `/` 192 GiB 중 68 GiB 가용 |
| Git / GitHub CLI | git 2.34.1, gh 2.4.0; 개인 계정 `MPEffinc` 인증 확인, 토큰 비출력 |
| Docker | CLI/daemon 28.3.2, 접근 성공 |
| kind / kubectl / Helm | kind 0.33.0; kubectl 1.32.13; Helm 4.3.1 |
| Python / uv | Python 3.10.12; uv 0.13.3; `python3 -m venv`는 ensurepip 부재, `uv venv` 성공 |
| Foundry | 호스트 `anvil`/`forge` 없음; `ghcr.io/foundry-rs/foundry:stable` 이미지는 pull됨. 컨테이너 기반 사용을 Phase 1에서 digest 고정 후 검증할 것 |
| Cilium / Falco | cilium CLI 0.18.5, 호스트 Falco 없음; 전용 클러스터에는 설치하지 않음 |
| 기존 클러스터 | `sregym-lab` 존재, 기존 Docker 컨테이너 보존; 기본 kubeconfig current-context 없음 |
| 전용 클러스터 | `kubechainguard` 단일 control-plane, Kubernetes v1.32.2, Ready; `.runtime/kubeconfig` 별도 보관 |
| 네임스페이스 | `chain`, `web`, `wallet` Active; 기본 시스템 namespace 외 새 워크로드 없음 |

## 수행한 검증

| 명령·검사 | 결과 |
| --- | --- |
| `docker info`, `kind get clusters` | 성공. 기존 클러스터와 신규 클러스터 모두 확인 |
| `./scripts/setup-cluster.sh` | 성공. 첫 `v1.32.13` 이미지 시도는 태그 부재로 실패한 뒤 공식 digest `v1.32.2`로 성공 |
| `KUBECONFIG=.runtime/kubeconfig kubectl get nodes` | 전용 노드 Ready |
| `./scripts/smoke-test.sh` | 임시 namespace 생성·삭제, Secret/ConfigMap API get, Audit 이벤트 확인 성공 |
| Audit 본문 검증 | 최종 stage 이벤트에서 사용자·리소스·동작·200 확인, 모든 레코드 `Metadata`, `requestObject`/`responseObject` 없음, 테스트 sentinel 문자열 없음 |
| `uv pip install --python .venv/bin/python -e '.[dev]'` | 성공; FastAPI 0.115.12, web3.py 7.10.0, PyYAML 6.0.2, pytest 8.3.5 import 성공 |
| `make check` | bash 문법·Python 컴파일·설정 검사·pytest 3개 성공 |
| Anvil RPC | 미실행. 이미지 확인 과정에서 일시 실행된 기본 Anvil 컨테이너는 중지했고 애플리케이션은 Phase 1 작업 |

감사 로그 파일은 root:root 0600이며 Git 제외 경로 `.runtime/audit-logs/audit.log`에 있다. Smoke 검증은 `docker exec`로 컨테이너 내부 파일을 읽되 내용을 출력하지 않는다. 로그인 토큰·kubeconfig·Secret 본문을 문서에 기록하지 않았다.

### 실수와 후속 조치

Foundry 컨테이너에 `anvil --version`을 전달했을 때 이미지 entrypoint가 기본 Anvil 노드를 실행해, 공개된 개발용 기본 계정 키를 터미널에 출력했다. 프로젝트 Treasury/Attacker 키는 당시 아직 생성하지 않았고 어떤 키도 Git에 추가하지 않았다. 해당 임시 컨테이너는 중지했다. Phase 1에서는 이미지의 실제 CLI를 확인하고 `--quiet --accounts 0`으로 실행했다.

## CP1 추가 관찰 (2026-11-26 UTC)

- Foundry 이미지 digest `sha256:043752653d5be351c71709091b3db97c4421c907eb40ea294195e7f532aadf46`, Forge `1.5.1-stable`. `anvil --help`에서 `--quiet`, `--accounts`, `--chain-id`, `--host`를 확인했다. 이 버전은 `--silent`가 없어 `--quiet` 사용. 전용 Anvil Pod 로그는 빈 상태로 검증했다.
- `chain`의 Anvil Deployment와 내부 Service, `web` dApp, `wallet` Wallet API/PVC가 Ready. Secret은 wallet namespace에만 생성; 값은 출력하지 않았다.
- 독립 생성 로컬 키 파일은 `.runtime`에 0600으로 저장했고 Git 제외 경로임을 확인할 것. Anvil 기본 키를 Treasury로 사용하지 않았다.
- 첫 정상 출금에서는 승인/receipt/Transfer는 성공했지만 Wallet이 반환한 해시에 `0x` 접두사가 없어 dApp 거래 조회 검사가 실패했다. 해시 형식을 수정하고 전용 체인·승인 DB를 초기화해 재검증했다. 최종 결과는 `results/cp1-normal.json`과 `docs/PROGRESS.md`에 기록한다.
- CP0 당시 sudo 비대화형 실행 실패 기록은 당시 관찰이다. 이후 별도 사용자 요청에 따른 재검사에서 `sudo -n true`가 성공했으며, CP1에서는 sudo를 사용하지 않았다.
- `make check`: pytest 6개 PASS, Shell/Python 문법·Ruff·설정 검사 PASS. Forge 테스트 4개 PASS. `make test-chain`: RPC chainId 31337, 배포 receipt 1, 총 공급량 1,000 TEST 확인. `make test-normal`: 전용 상태 재설정, 웹 Pod의 무인증 출금 HTTP 401, Wallet 관리자 출금 10 TEST, 정확한 승인 hash·receipt·Transfer·잔액 변경 확인. `scripts/check-secret-exposure.py`는 알려진 테스트 키·관리자 토큰이 감사 및 workload 로그에 없는 것을 확인했다.

## CP2 추가 관찰 (2026-11-26 UTC)

- `make test-attack`: A1~A4 각각 전용 체인·Wallet 승인 PVC·실험용 RBAC를 초기화해 실행. A1 `web-sa` Secret GET 403, A2 취약 RoleBinding 적용 뒤 동일 GET 200. 감사 이벤트의 user/verb/objectRef/status와 `Metadata` 레벨을 확인했다.
- A3은 호스트의 사전 유출 테스트 키로, A4는 웹 Pod의 마운트 SA 토큰을 통한 Secret 조회 후 키를 메모리에서 사용하여 각각 100 TEST를 직접 전송했다. 각 독립 체인 실행에서 Treasury 1,000→900, Attacker 0→100, receipt 1, Transfer 100 TEST, 해당 hash 승인 레코드 0을 확인했다. A4의 `kubectl exec` 사용자 `kubernetes-admin`와 실제 Secret GET 사용자 `system:serviceaccount:web:web-sa`를 분리해 기록했다.
- A3/A4의 transaction hash는 같았지만 genesis hash 기반 `chain_run_id`는 달랐다. 탐지/평가 단계는 두 실행을 구별해야 한다. 비밀 제거 증거는 `results/cp2-attack.json`이다.
- `make check`: pytest 7개 및 Shell/Python/Ruff/설정 PASS. `make test-chain`: 공격 후 Treasury 900/Attacker 100을 읽고 총 공급량과 배포 receipt 검증 PASS. 알려진 로컬 테스트 키·관리자 토큰의 감사 및 workload 로그 노출 검사 PASS. 마지막에 취약 RoleBinding/Role을 제거했고 `web-sa`의 wallet Secret 조회 권한은 다시 거부 상태다.
- CP2 구현 Commit `513b2674981a30b7e6b3a9cde7380f338deb58c3` Push 후 원격 `main` SHA 일치, private 개인 계정 저장소 확인. GitHub Actions의 정적/Python/Forge/추적 파일 비밀 검사 PASS. Kubernetes 통합 실험은 로컬에서 수행했으며 CI에 포함하지 않는다.

## CP3 추가 관찰 (2026-11-26 UTC)

- 전용 `kind-kubechainguard`에서 N2/A1~A4를 새 체인과 승인 PVC로 각각 재실행했다. 정상 N2의 감사/승인/Transfer 15/1/1건에서 무경보, A1 10/0/0에서 K01, A2 18/0/0에서 K01, A3 15/0/1에서 B01, A4 21/0/1에서 K01+B01+X01. 에피소드 UUID, 체인 UUID, 비밀 없는 요약은 `results/cp3-integration.json`; 정규화 원본과 정답은 별도 `.runtime` 경로에 보관한다.
- 첫 통합 실행에서는 Python 모듈 경로로 수집이 실패했고 다음 reset이 시작되던 제어 오류를 발견했다. 이후 실패 시 즉시 종료하도록 변경했다. 두 번째 실행의 N2에서 HexBytes와 Wallet의 `0x` 해시 표기가 달라 B01 오탐이 발생했고, 정규화 후 전체 CP3를 재실행했다. 실패한 실행은 최종 PASS 집계에 넣지 않았다.
- Falco 엔진은 설치/실행하지 않았다. 공개 k8saudit Secret 접근 규칙을 참고한 자체 B0 규칙이다. 일괄 수집과 판단만 실측했으며 실시간 탐지 지연은 미측정이다.

## CP4 추가 관찰 (2026-11-26 UTC)

- 전용 클러스터에서 12개 시나리오 각각 5회 새 체인·승인 PVC로 실행, 60/60 VALID. 각 실행의 사전 Treasury 1,000/Attacker 0 TEST, 배포 receipt 성공, 고유 체인 UUID와 에피소드 UUID를 확인했다. 관측 이벤트에 정답 필드·Secret 본문·인증값이 없고 현재 규칙 재계산과 저장 경보가 60/60 일치했다.
- N6 승인 수집은 체인 수집 뒤 실제 2.139~2.157초 지연(5회), B01 오탐 0. 초기 개발 Smoke에서 블록 초 단위 시각으로 A4 X01 한 번 미탐; 1초 정밀도 허용 뒤 별도 60회 새 평가를 완료했다. 개발 결과는 `results/cp4-development.json`으로 분리.
- 최종 confusion matrix와 FP/FN 및 규칙별 결과는 `docs/CP4_EVALUATION.md`와 `results/cp4-summary.json`. `make check` pytest 26개, Forge 4개, 알려진 로컬 비밀의 감사/workload 로그 노출 검사 PASS. 실시간 탐지 지연과 넓은 환경 일반화는 검증하지 않았다.
- CP4 구현 Commit `293cf1a84cdee03e96a509306b341348642d6cc6`을 개인 계정 private 저장소 `main`에 Push해 원격 SHA 일치를 확인했다. GitHub Actions 정적/Python/Forge/추적 파일 비밀 검사도 PASS. 로컬 Kubernetes 통합 실험은 CI에서 재실행하지 않았다.

## CP5 방어 검증 (2026-11-26 UTC)

- `kind-kubechainguard`에서 D0/D1/D2/D1+D2/기유출 키 조건을 각각 3회 새 체인으로 실행, 15/15 VALID. 초기 Treasury 1,000/Attacker 0, 정상 관리자 토큰, 승인 DB 0건을 매회 확인했다. 모든 조건에서 승인된 10 TEST 출금의 SQLite hash·receipt·Transfer·잔액 변화와 웹 파드의 Wallet HTTP 401을 재검증했다.
- D0와 기유출 키 조건은 100 TEST 무승인 이전 3/3, D1/D2/통합은 0/3. D1의 토큰 파일 부재, D2의 실제 파드 요청 403과 `web-sa` 감사, 취약 RBAC가 남아 있는 D1의 토큰 부재를 분리해 검증했다. 비밀 제거 근거는 `results/cp5-defense.json`과 `docs/CP5_DEFENSE_EVALUATION.md`에 있다.
- 최종 dApp Deployment `automountServiceAccountToken=false`, Ready 1; 취약 RoleBinding 부재, `web-sa`의 wallet Secret get/list/watch 권한 거부, 전용 클러스터와 별개 `sregym-lab` 보존. CP4 두 결과 파일 SHA-256은 방어 실험 전후 동일하다.
- CP5 방어 Commit `106240dfdbe438e2b6d9097a3eebd7d55b180ee0`을 private 개인 저장소 `main`에 Push해 원격 SHA와 GitHub Actions 정적/Python/Forge/비밀 검사 PASS를 확인했다.

## CP5 최종 제출물 (2026-11-26 UTC)

- `python-pptx`로 편집 가능한 11장 PPTX를 생성하고 LibreOffice로 11쪽 PDF를 렌더했다. Poppler 이미지 렌더를 검토했으며 `presentation/preview.png`를 저장했다. 슬라이드의 수치 원본은 동결된 CP4·CP5 집계다.
- `make verify-final`에서 Python 30 tests, Forge 4 tests, CP4 SHA/재계산, CP5 15회 재계산, 자료 및 README 링크, PPTX/PDF 구조, 비밀 검사, 전용 kind 노드·웹 Pod 방어 상태, 취약 Role/RoleBinding 부재, `web-sa` Secret get/list/watch 거부, 기존 `sregym-lab` 보존을 확인했다.
- `kubectl auth can-i`는 거부(`no`)에서 exit code 1을 반환한다. 최종 검증기는 이 정상 거부 동작을 반영하도록 수정했다. 원본 60회 탐지 결과는 다시 실행하거나 수정하지 않았다.
