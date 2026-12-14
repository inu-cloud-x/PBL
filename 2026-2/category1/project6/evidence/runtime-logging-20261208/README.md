# KubeChainGuard 실행 로그와 증거

2026-12-08 UTC에 분리된 `kind-kcg-observe-1208` 클러스터에서 정상 출금, A4 공격과 사후 탐지, 방어 5조건, N1–N6·A1–A6 단회 회귀를 실행했다. 이 디렉터리에는 그 실행의 터미널 stdout·stderr, Wallet Pod 진단 로그, 필요한 Kubernetes Audit Metadata, 정규화 이벤트, 승인 DB·체인 조회 결과를 보존한다. **기존 CP4 60회·CP5 15회 평가 결과와 별개의 새 실행**이다.

실행 복제본은 `/home/cclab/kcg-observe-20261208`이었다. 원본과 충돌하지 않도록 클러스터 이름, 로컬 포트(28545·28080·28081), 서비스 이미지 태그만 복제본에서 바꿨다. 기존 `kubechainguard`와 `sregym-lab` 클러스터는 조작하지 않았고, 실행 후 임시 클러스터를 삭제했다. 이 저장소의 로깅 구현은 `c8fdee4`에 있다. 방어 5조건 실행 뒤 Wallet 로그 수집 실패가 방어 판정을 바꾸지 않도록 예외 처리만 추가했으므로, 그 예외 경로는 정적·단위 검사로 확인했고 5조건 통합 실행은 추가 전의 동일한 성공 경로에서 수행됐다.

## 실행 명령과 결과

| 명령 | UTC 시작–종료 | 결과 | 실제 터미널 출력 |
| --- | --- | --- | --- |
| `make test-normal` | 06:58:53–06:59:19 | 종료 0, 관리자 10 TEST 승인 출금 | [stdout](normal/run.stdout), [stderr](normal/run.stderr), [명령·시각](normal/run.meta) |
| `.venv/bin/python -m evaluation.run A4` | 07:00:13–07:01:07 | 종료 0, Secret GET 200·무승인 100 TEST·K01/B01/X01 | [stdout](a4/run.stdout), [stderr](a4/run.stderr), [명령·시각](a4/run.meta) |
| `make test-defense` | 07:02:23–07:05:32 | 종료 0, 5조건 모두 VALID | [stdout](defense/run.stdout), [stderr](defense/run.stderr), [명령·시각](defense/run.meta) |
| `.venv/bin/python -m evaluation.run --smoke` | 07:06:05–07:12:43 | 종료 0, 12/12 VALID | [stdout](regression/run.stdout), [stderr](regression/run.stderr), [명령·시각](regression/run.meta) |

`run.stdout`와 `run.stderr`는 실행 당시 별도로 캡처한 터미널 스트림이다. `KCG_LOG`는 프로그램이 stderr에 낸 실제 UTC 진단 로그다. 하위 프로세스의 원시 예외 stderr는 자격증명 노출 방지를 위해 전달하지 않았다. `wallet-pod.stdout`는 `kubectl logs`에서 `KCG_LOG` 행만 필터링한 실제 Pod 로그다. 요약 JSON이나 아래 교차 검증 결과를 터미널 원본으로 해석하면 안 된다.

## 정상 출금: 요청 ID로 HTTP·승인·체인 연결

`request_id=8a14a5de-d414-4d6f-8fae-fc31a94e9c9c`, 거래 해시 `0x18371e01ff34a7ff723eb90ffe24f3cc111e43f1e7fe4a5672037c96f5a60019`를 기준으로 [Wallet Pod 로그](normal/wallet-pod.stdout)의 요청 수신 → 서명 → SQLite `signed` 저장 → Anvil 전송 → Receipt 확인 → `confirmed` 갱신을 읽는다. [승인 DB 직접 조회](normal/approval-db-query.stdout)는 같은 요청·해시의 `confirmed` 행을, [체인 직접 조회](normal/chain-receipt-query.stdout)는 Receipt 1·Transfer 10 TEST·Treasury 990·수신자 10 TEST를 확인한다. [테스트 결과 JSON](normal/result.json)은 별도의 정제 결과다.

## A4: 같은 실행의 Secret 조회·직접 거래·경보

이 실행의 `episode_id=76847c4c-4dcb-4e2b-a2a1-d764d325da21`, `chain_execution_id=e41d839c-69c1-4f2c-a377-ac9da65be9f2`다. [공격 및 수집·탐지 로그](a4/run.stderr)는 웹 Pod의 SA 토큰 사용, Kubernetes Secret GET 200, Wallet API를 거치지 않은 직접 거래, 승인 0건, 후속 오프라인 분류를 시간순으로 보여준다. 거래 해시는 `0x2c604ecef1634939fc5eb7d07ad26e808136a669c6e481d70e2970924dc58e8e`다.

[Audit 원본에서 선택한 Metadata 필드](a4/audit-metadata.stdout)의 `audit_id=50e4f716-1e59-4e8d-86ca-4276ea464ed8`은 [전체 정규화 이벤트](a4/events.jsonl)의 Secret GET 200 및 [경보](a4/alerts.jsonl)의 K01·X01과 일치한다. 같은 거래 해시는 Transfer 이벤트, B01·X01, [체인 직접 조회](a4/chain-receipt-query.stdout)에 있다. [승인 DB 직접 조회](a4/approval-db-query.stdout)는 승인 0건을 확인한다. [에피소드 결과](a4/episode.json)는 K01 1, B01 1, X01 1을 기록한다.

Audit 파일은 `ResponseComplete`인 해당 요청의 **원본 이벤트에서 선택한 Metadata 필드**이며, 원본 Audit 로그 전체나 Secret 응답 본문이 아니다. `events.jsonl`은 수집기가 만든 정규화 자료다. `episode_id`와 `chain_execution_id`는 실험 제어기가 부여한 값이므로 운영 환경의 보편적인 인과 식별자로 간주할 수 없다. 탐지는 거래가 끝난 뒤 실행됐다.

## 방어와 회귀

[방어 실행 로그](defense/run.stderr), [조건별 결과](defense/episodes.json), [D0·D2 Audit Metadata](defense/audit-metadata.stdout)를 함께 본다. 각 조건은 이번에 **1회씩** 실행됐다.

| 조건 | Secret 요청 또는 실패 위치 | 공격 직후 Treasury/공격자 TEST | 정상 출금 |
| --- | --- | --- | --- |
| D0 | Secret GET 200, 직접 거래 성공 | 900/100 | `confirmed`, Receipt 1 |
| D1 | SA 토큰 파일 부재, API 요청 전 실패 | 1000/0 | `confirmed`, Receipt 1 |
| D2 | API 요청 후 RBAC 403 | 1000/0 | `confirmed`, Receipt 1 |
| D1D2 | 토큰 파일 단계에서 먼저 실패 | 1000/0 | `confirmed`, Receipt 1 |
| RESIDUAL | Host의 사전 보유 키로 직접 거래 성공 | 900/100 | `confirmed`, Receipt 1 |

각 조건의 정상 출금 Pod 로그는 [`defense/wallet-pod/`](defense/wallet-pod/)에 에피소드 ID별로 있다. [단회 회귀 비교](regression/comparison.json)는 12/12 VALID, 기존 CP4의 대응 시나리오와 동일한 경보 건수, 새 이벤트 재분류와 저장 경보의 12/12 일치를 기록한다. [단회 에피소드 행](regression/scenarios.json)과 [실제 stderr](regression/run.stderr)가 근거다. 이는 CP4의 전체 60회 성능 지표를 다시 측정한 결과가 아니다.

## 검증과 보존 범위

[교차 검증](verification.json)의 10개 항목이 모두 통과했다. 알려진 실험용 개인키·관리자 토큰 값의 증거 파일 내 일치 항목은 0건이었고, Audit는 Metadata만 포함한다. [파일 목록과 SHA-256](manifest.json)은 복제본의 보존 파일을 바이트 단위로 복사한 결과다. 전체 Kubernetes Audit 로그, 키·ServiceAccount 토큰·관리자 Bearer 본문은 포함하지 않는다. 테스트 환경 구성과 정리 시각은 [`environment/`](environment/)의 메타 파일에 있다.
