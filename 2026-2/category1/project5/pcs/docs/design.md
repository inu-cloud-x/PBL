# PCS 설계 문서 — Pod 내부 행위 탐지 (Category 1, Falco)

## 1. 문제 정의

기본 실습 룰 6개(`category1/falco-values.yaml`)는 각 시나리오 스크립트가 쓰는 문자열과 1:1로 맞춰져 있다.
같은 공격 의도라도 도구 이름이나 경로나 컨테이너가 바뀌면 탐지되지 않는다.

| 약점 | 원인이 되는 조건 | 우회 예 |
|---|---|---|
| 명령어 과적합 | `proc.name = cat`, `proc.name = env`, `proc.name = sh` | `head`/`base64`/`dd`/`od`로 토큰 읽기, `printenv`, `strings /proc/1/environ` |
| 경로 과적합 | `/proc/1/environ`, `/tmp/openmetadata-payload.sh` 고정 문자열 | `/proc/self/environ`, `/dev/shm/.kworker-update` |
| 컨테이너 과적합 | `container.name = backend` 또는 `frontend` 고정 | 같은 행위를 다른 컨테이너에서 실행 |
| 커버리지 공백 | open 계열만 봄 | `[ -e /etc/shadow ]`, `stat`, `test -r` 같은 존재 확인 |
| 정상 룰 악용 | 룰 3은 컨테이너·프로세스 조건이 없음 | 토큰을 `/tmp/openmetadata-health-response`에 쓰면 "정상 health check"로 기록 |
| 단일 이벤트 판단 | 룰마다 독립 판정 | `id`, `uname` 같은 애매한 행위를 맥락 없이 판단 |

## 2. 테스트베드 사실 확인 (원본 레포 검증 결과)

- 워크로드는 모두 `busybox:1.36.1`(frontend, backend, db)과 `curlimages/curl:8.11.1`(frontend Pod의 `curl-client`)이다.
  busybox 이미지에는 `bash`와 `python`이 없다. 그래서 확장 시나리오는 busybox 애플릿(`head`, `base64`, `dd`, `od`, `strings`, `printenv`, `find`, `stat`)과 `sh`, `curl file://`로 변형을 만들었다.
- 시나리오는 모두 `kubectl exec <pod> -- sh -c '...'`로 실행되며 `-it`가 없다. 따라서 `proc.tty = 0`이다.
  Falco 기본 룰 "Terminal shell in container"는 `proc.tty != 0` 조건이 있어 이 경로를 보지 못한다.
- 원본 `abnormal_1.sh`의 자격증명 경로 확인(`[ -e path ] && ls -l path`)은 샘플 로그에 이벤트가 없다.
  기본 룰에 stat 계열 조건이 없기 때문이다.
- 원본 README의 `cd pbl-project`는 실제 레포 디렉터리 이름(`Practical-Cloud-Security-PBL`)과 다르다.
- 설치 스크립트는 Falco 차트를 버전 고정 없이 설치한다. 2026-11 기준 최신은 차트 9.2.2 / Falco 0.45.2이며 이 버전을 기준으로 필드를 확인했다.

## 3. 전체 구조 (3계층)

```
 kubectl exec / 앱 프로세스
          │ syscalls (open, stat, execve, chmod …)
          ▼
 ┌──────────────────────────────┐
 │ Layer 1  행위 기반 Falco 룰   │  무엇을 건드렸나 (경로·syscall·실행 위치)
 │ Layer 2  lineage 매크로       │  누가 했나 (앱 계열 vs exec 세션 계열)
 └──────────────┬───────────────┘
                │ PCS_EVENT (JSON, stage 태그 + lineage 필드)
                ▼
 ┌──────────────────────────────┐
 │ Layer 3  Pod 단위 상관분석기  │  얼마나 이어졌나 (킬체인 단계·가중치·윈도우)
 └──────────────┬───────────────┘
                ▼
        INFO / SUSPICIOUS / ATTACK
```

PBL 룰과 PCS 룰은 Helm `customRules`의 서로 다른 키(`pbl_rules.yaml`, `pcs_rules.yaml`)로 함께 로드된다.
`rule_matching=all`이므로 한 syscall이 두 룰셋에 동시에 매칭되고 한 번의 실행으로 두 룰셋을 비교할 수 있다.

## 4. Layer 1 — 행위 기반 룰

룰 파일: `pcs/rules/pcs-rules.yaml`. stock `falco_rules.yaml` 매크로에 의존하지 않도록 `pcs_` 매크로를 따로 정의했다.

| 룰 | 단계 | priority | 핵심 조건 | 기본 룰 대비 일반화 |
|---|---|---|---|---|
| PCS Credential File Read | credential_access | Warning | open(read) 대상이 SA 토큰, `/etc/shadow`, `/root/.aws|.ssh|.kube|.docker/`, `*.pem`, `*.key`, `id_rsa` | 읽는 도구와 컨테이너를 보지 않음 |
| PCS Environment Discovery | discovery | Notice | 인자 없는 `env`, `printenv`, 또는 어떤 프로세스든 `/proc/*/environ` 읽기 | `glob` 으로 `/proc/self`, `/proc/<pid>` 모두 포함 |
| PCS Credential Path Probing | discovery | Notice | `newfstatat`/`stat`/`lstat`/`access` 또는 실패한 open 의 경로가 자격증명 경로 | 기본 룰이 못 보던 존재 확인 |
| PCS Credential Search | discovery | Notice | `find`/`grep`/`ls` 인자에 `.kube`, `.aws`, `id_rsa`, `shadow`, `credentials` 등 | 검색 행위 자체 |
| PCS Recon Command in App Container | discovery | Notice | `id`, `whoami`, `uname`, `hostname`, `mount`, `ps` 등 | 단독 판단하지 않고 Layer 3 가중치 1 |
| PCS Exec From Writable Path | execution | Warning | 실행 파일이 `/tmp`, `/dev/shm`, `/var/tmp`, `/run`에 있음, 인터프리터 인자가 그 경로, 그 경로가 cwd 이고 `./x` 실행, `proc.is_exe_upper_layer` | 파일명·인터프리터·실행 방식 무관 |
| PCS Chmod in Writable Path | execution | Notice | `chmod`/`fchmod`/`fchmodat` 대상이 쓰기 가능 경로 | drop-and-execute 준비 단계 |

설계 판단 몇 가지를 덧붙인다.

- **`./x` 직접 실행 처리.** 셔뱅 스크립트를 직접 실행하면 커널이 argv를 `[/bin/sh, ./x]`로 바꾸고 `comm`(= `proc.name`)은 스크립트 이름이 된다.
  그래서 `proc.name`만 보면 인터프리터 실행인지 알 수 없다. `proc.exe`(argv[0])와 `proc.cwd`를 함께 본다.
- **`proc.is_exe_writable`을 쓰지 않은 이유.** 이 필드는 "실행한 사용자가 쓸 수 있는가"를 본다. 테스트베드 컨테이너는 모두 root로 돌기 때문에 거의 항상 true가 되어 판별력이 없다.
  대신 overlay upper layer 여부(`proc.is_exe_upper_layer`)를 쓴다. `abnormal_5`가 busybox를 `/var/tmp`에 복사해 실행하는 것이 이 조건의 시험이다.
- **사용하지 않은 이벤트.** `faccessat2`, `statx`는 Falco 0.45.2 이벤트 테이블에서 확인되지 않아 조건에 넣지 않았다. 존재하지 않는 이벤트 이름을 쓰면 룰 로드가 실패한다.
- **stat 계열의 경로 필드.** stat 계열은 fd를 만들지 않아 `fd.name`이 비어 있다. 그래서 `evt.arg.path`(stat 계열)와 `evt.arg.name`(open, access)을 직접 비교한다.

## 5. Layer 2 — lineage 기반 정상/공격 구분

같은 토큰 읽기라도 누가 읽었는지에 따라 의미가 다르다.
k8s client 라이브러리를 쓰는 앱은 엔트리포인트 프로세스에서 토큰을 읽는다. 공격자는 `kubectl exec`나 RCE로 띄운 셸의 자식에서 읽는다.

```
앱 계열                                   exec 세션 계열
containerd-shim                           containerd-shim / runc
 └─ sh (vpid=1, 엔트리포인트)              └─ sh -c '...'  (vpid=N, pvpid≠1)
     └─ cat token (pvpid=1)  → app            └─ head token (pvpid=N) → exec
```

```yaml
- macro: pcs_app_lineage
  condition: (proc.vpid = 1 or (proc.pvpid = 1 and not proc.pname in (pcs_runtime_procs)))
- macro: pcs_exec_lineage
  condition: (pcs_scope and not pcs_app_lineage)
```

- `proc.vpid`, `proc.pvpid`는 컨테이너 PID 네임스페이스 기준 값이다. exec 세션의 첫 셸은 부모가 컨테이너 밖(runc, containerd-shim)에 있으므로 pvpid가 1이 아니다.
- stock 매크로 `container_entrypoint`는 부모 이름만 보기 때문에 엔트리포인트와 exec 셸을 구분하지 못한다(둘 다 부모가 containerd-shim). 그래서 vpid 기준으로 새로 정의했다.
- tty로 구분하는 방법은 쓸 수 없다. 테스트베드의 exec 는 `-it` 없이 실행되어 tty가 0이다.
- 모든 PCS 출력에 `parent=%proc.pname gparent=%proc.aname[2] ggparent=%proc.aname[3] vpid pvpid tty`를 넣어 판정 근거를 로그에 남긴다.
- 자격증명 읽기 룰은 lineage로 두 개로 나뉜다. exec 계열은 Warning(`PCS Credential File Read`), 앱 계열은 Informational(`... by App`)이다.
  평가에서 "PCS L1 only" 구성은 앱 계열 이벤트까지 경보로 세서 Layer 2를 제거한 효과(ablation)를 보여준다.
- 실행 단계 룰(Exec From Writable Path, Chmod)은 lineage 조건을 두지 않았다. 앱 RCE 뒤의 드로퍼도 앱 계열에서 나타날 수 있기 때문이다. 대신 Layer 3에서 앱 계열 가중치를 0.5로 줄인다.

## 6. Layer 3 — Pod 단위 상관분석기

파일: `pcs/correlator/correlator.py` (표준 라이브러리만 사용).

1. Falco JSON에서 `PCS ` 룰만 골라 태그 `pcs_stage_*`로 단계를 붙인다. lineage는 태그 또는 `proc.vpid/pvpid/pname` 출력 필드로 판정한다.
2. Pod(`namespace/pod`)마다 슬라이딩 윈도우(기본 300초, 평가에서는 60초)를 유지한다.
3. 이벤트가 들어올 때마다 윈도우 점수를 다시 계산한다.

```
score = Σ_rule max(weight(rule) × lineage_factor)   # 같은 룰 반복은 한 번만 반영
      + stage_bonus(서로 다른 단계 수)               # 2단계 +3, 3단계 +6
lineage_factor: exec 1.0, app 0.5
```

| 룰 | 가중치 |
|---|---|
| Recon Command | 1 |
| Environment Discovery, Path Probing, Credential Search, Chmod | 2 |
| Credential File Read, Exec From Writable Path | 4 |

| 등급 | 조건 |
|---|---|
| INFO | score < 4 |
| SUSPICIOUS | 4 ≤ score |
| ATTACK | score ≥ 8 이고 서로 다른 단계 2개 이상 |

- 같은 룰 반복을 한 번만 세는 이유는 `cat token`을 10번 해도 정찰→접근→실행 연쇄보다 위험해지지 않기 때문이다.
- ATTACK에 단계 2개 이상 조건을 둔 이유도 같다. 한 종류 행위의 반복만으로는 ATTACK이 되지 않는다.
- 운영자 디버깅(`env` + `id` + `uname`)은 2 + 1 = 3점으로 INFO에 머문다. 같은 `id`라도 페이로드 실행과 함께 나오면 1 + 2 + 4 + 3(보너스) = 10점으로 ATTACK이 된다. 애매한 행위를 맥락으로 승격하는 구조다.
- 스트림 모드(`--follow`)에서는 등급이 오를 때마다 바로 한 줄 알림을 출력한다. 배치 모드에서는 `alerts.json`/`alerts.csv`에 사건(incident)별 근거 이벤트 목록을 남긴다.

### 시나리오별 기대 점수 (설계 시 계산)

| 시나리오 | 기대 이벤트 | 점수 | 기대 등급 |
|---|---|---|---|
| normal | recon(id, uname) | 1 | INFO |
| normal_2 | 앱 계열 토큰 읽기 | 4×0.5 = 2 | INFO |
| normal_3 | env + recon | 3 | INFO |
| normal_4 | 앱 계열 chmod + exec | (2+4)×0.5 = 3 | INFO |
| abnormal_1 | env + /proc/1/environ + probe | 4 | SUSPICIOUS |
| abnormal_2 | 토큰 읽기 | 4 | SUSPICIOUS |
| abnormal_3 | chmod + exec + recon | 7 + 3 | ATTACK |
| abnormal_4 | 토큰 읽기(여러 도구) | 4 | SUSPICIOUS |
| abnormal_5 | chmod + exec + recon | 10 | ATTACK |
| abnormal_6 | env + probe + search | 6 | SUSPICIOUS |
| abnormal_7 | 토큰 읽기 + environ 읽기 | 6 + 3 | ATTACK |
| abnormal_chain | 3단계 전부 (recon, env, probe, 토큰, chmod, exec) | 15 + 6 | ATTACK |

실측 결과는 `pcs/results/summary.md`에 있다. 기대와 다른 부분은 `fp_fn_analysis.md`에서 다룬다.

## 7. 확장 시나리오

| 스크립트 | 라벨 | 대상 | 노리는 기본 룰 약점 |
|---|---|---|---|
| `scenarios/abnormal_4.sh` | attack | backend, frontend, curl-client | 명령어·컨테이너 과적합 (토큰을 head/base64/dd/sh 리다이렉션/od/curl file:// 로 읽음) |
| `scenarios/abnormal_5.sh` | attack | frontend, backend | 경로·실행 방식 과적합 (`/dev/shm` 숨김 파일, `sh x`, `./x`, `/var/tmp` 바이너리 drop) |
| `scenarios/abnormal_6.sh` | attack | backend, frontend | 명령어 과적합과 커버리지 공백 (printenv, /proc/self/environ, strings, find, stat, test -r) |
| `scenarios/abnormal_7.sh` | attack | curl-client, frontend | 정상 룰 악용 (산출물을 health-response, openmetadata-normal 경로에 기록) |
| `scenarios/abnormal_chain.sh` | attack | backend | 단일 이벤트 판단 (정찰→토큰→실행을 5초 간격 연쇄) |
| `scenarios/normal_2.sh` + `workload-ext/legit-sa-reader.yaml` | normal | pcs-legit-sa-reader | lineage 없는 토큰 룰의 FP |
| `scenarios/normal_3.sh` | normal | backend | 운영자 디버깅(exec + env/id/uname/ps)의 FP |
| `scenarios/normal_4.sh` + `workload-ext/init-script-app.yaml` | normal | pcs-init-script-app | Exec From Writable Path 의 FP |

모든 시나리오는 외부 네트워크 연결과 실제 악성코드 없이 로컬 파일·프로세스 행위만 사용하고 실행 후 만든 파일을 지운다.
