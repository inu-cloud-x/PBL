# 시연 순서 — Recorded Demo 기본안

발표 시간 5~7분을 기준으로 작성했다. 영상 파일은 아직 촬영하지 않았다. 아래의 카드는 기존 실제 실행에서 생성된 비밀 제거 [기록 자료](../presentation/recorded-demo.json)이며 화면에 **Recorded Demo**를 표시한다. 이는 현재 클러스터 명령을 다시 실행한 영상이 아니다.

2026-12-08에 별도 격리 클러스터에서 재실행한 **실제 터미널·Wallet Pod 로그, Audit Metadata, 승인·체인 조회와 사후 경보**는 [실행 증거 인덱스](../evidence/runtime-logging-20261208/README.md)에 있다. 아래 `recorded-demo.json` 카드는 이전 CP4/CP5 결과를 사용하며, 새 재실행의 ID·결과와 혼합하지 않는다.

| 순서 | 화면·자료 | 말할 핵심 | 예상 시간 |
| --- | --- | --- | ---: |
| 1 | [아키텍처](ARCHITECTURE.md), Anvil/Wallet/dApp 구성 | 전용 kind와 TEST 토큰, 승인 DB·Audit·Transfer의 역할 | 35초 |
| 2 | [CP1 정상 결과](../results/cp1-normal.json) | 관리자 10 TEST 출금, 승인 hash·receipt·Transfer·잔액 일치 | 35초 |
| 3 | `recorded-demo.json` D0 카드 | SA 토큰+취약 RBAC→Secret GET 200→승인 없는 100 TEST, Treasury 900 | 45초 |
| 4 | `recorded-demo.json` A4 detection 카드 | 같은 에피소드 K01·B01·X01 관측; X01은 관계 근거 | 40초 |
| 5 | [CP4 비교표](CP4_EVALUATION.md) | B0/B1 관측 공백, B2와 P 이진 지표 동일, X01 5/5 | 45초 |
| 6 | `recorded-demo.json` D1·D2·D1D2 카드 | 토큰 파일 부재와 RBAC 403의 차이, 무단 이전 0 | 55초 |
| 7 | `recorded-demo.json` RESIDUAL 카드 | 기유출 키는 여전히 100 TEST 이전; 정상 출금은 모든 방어에서 유지 | 40초 |

### 화면 준비

1. 발표 자료 [PPTX](../presentation/KubeChainGuard.pptx)와 [발표 대본](PRESENTATION_SCRIPT.md)을 연다.
2. [Recorded Demo 카드](../presentation/recorded-demo.json)의 `episode_id`와 `source`를 표시한다. 키·JWT·원본 Secret·SQLite·kubeconfig를 화면에 띄우지 않는다.
3. 숫자는 [CP4 집계](../results/cp4-summary.json), [CP5 집계](../results/cp5-defense-summary.json)에서 대조한다.
4. 슬라이드와 화면 녹화에 **Recorded Demo — prior live run**이라는 표시를 유지한다. 영상 편집 시 실제 새 실행으로 묘사하지 않는다.

### 새 라이브 실험이 필요할 때

**별도 복제본에서만 실행한다.** 아래 명령은 전용 `kubechainguard`의 Anvil·승인 PVC를 초기화하고 결과 파일을 추가하거나 갱신할 수 있다. 기존 연구 클러스터 `sregym-lab`은 사용하지 않는다.

```bash
make preflight
make test-chain
make test-normal                 # CP1 결과 파일 갱신 가능
make test-attack                 # CP2 결과 파일 갱신 가능
make test-detection-integration  # CP3 결과 파일 갱신 가능
make test-defense                # CP5 결과에 5개 새 에피소드 추가
```

라이브 설명에서는 각 명령이 실제로 수행된 시각, 실패·재시도, 파드의 token mode와 RBAC 상태를 따로 밝힌다. 비밀은 출력하지 않는다. 종료 후 `KUBECONFIG=.runtime/kubeconfig kubectl -n web get deployment/dapp -o jsonpath='{.spec.template.spec.automountServiceAccountToken}'`이 `false`, 취약 wallet RoleBinding이 없음을 확인한다. `make verify-final`은 결과 건수를 고정해 검사하므로 새 실험을 추가한 복제본에서는 그 입력을 별도로 관리해야 한다.

### 영상 제작 체크

슬라이드 1→11을 5~7분에 맞춰 녹화하고 위 카드 순서대로 화면을 전환한다. 녹화 전에 토큰·키 파일이 열려 있지 않은지 확인하고, 녹화 후 영상 자체에서 주소·해시 외의 인증값이 보이지 않는지 직접 검토한다. 현재 저장소에는 녹화 영상이 없으며 제출 시스템 업로드도 수행하지 않았다.
