# 오탐(FP)·미탐(FN) 분석과 한계

> 이 문서의 1~3장은 룰 조건과 시나리오 설계에서 도출한 **분석**이다.
> 실측 수치는 `pcs/results/summary.md`(runner.sh → evaluate.py 출력)를 기준으로 하며, 실측이 분석과 다르면 4장에 기록한다.

## 1. 구성별로 예상되는 오탐·미탐

### 1.1 Baseline (기본 PBL 6룰)

| 시나리오 | 결과 | 이유 |
|---|---|---|
| abnormal_4 | FN | 토큰을 `cat`이 아닌 도구로 읽거나 backend 가 아닌 컨테이너에서 읽음 (`proc.name = cat`, `container.name = backend` 조건) |
| abnormal_5 | FN | 페이로드 경로가 `/tmp/openmetadata-payload.sh`가 아님 |
| abnormal_6 | FN | `printenv`, `/proc/self/environ`, `strings`는 룰 4의 조건 밖. stat/test 는 어떤 룰도 보지 않음 |
| abnormal_7 | FN, 그리고 "정상" 오분류 | 룰 3과 룰 2가 공격 산출물 기록을 `scenario=normal`로 기록함. 탐지 실패보다 나쁜 결과로 볼 수 있다 |
| abnormal_chain | FN | `head`로 토큰을 읽고 `/dev/shm/.s`를 실행하므로 룰 4·5·6 모두 벗어남. 첫 단계의 `printenv`도 룰 4 밖 |
| normal 계열 | TN | 정상 룰은 Informational 이고 공격 라벨 룰이 매칭되지 않음 |

Baseline 은 정밀도가 높고 재현율이 낮다. 탐지 기준이 공격 스크립트의 문자열이기 때문에 원본 3개 시나리오만 맞힌다.

### 1.2 PCS Rules (Layer 1 + 2)

| 시나리오 | 결과 | 이유 |
|---|---|---|
| normal | FP | `id`, `uname`이 exec 세션에서 실행되어 Recon(Notice)이 발생 |
| normal_3 | FP | 운영자 디버깅의 `env`, `id`, `ps`가 Environment Discovery·Recon 에 매칭 |
| normal_4 | FP | 엔트리포인트가 `/tmp/app-init.sh`를 chmod 후 실행 → Exec From Writable Path, Chmod |
| normal_2 | TN | 토큰 읽기가 앱 계열이라 Informational(`... by App`)만 남음 |
| 공격 전부 | TP 예상 | 단, 아래 2장의 미탐 가능성 참고 |

룰 단독으로는 재현율이 높지만 exec 기반 정상 운영 작업이 모두 경보가 된다. 이것이 Layer 3 을 둔 이유다.

### 1.3 PCS L1 only (Layer 2 제거 ablation)

normal_2 가 추가로 FP 가 된다. 앱이 5초마다 토큰을 읽으므로 관찰 25초 동안 약 5건의 경보가 생긴다.
lineage 구분이 없으면 k8s API 를 쓰는 모든 앱이 경보 소스가 된다는 점을 보여준다.

### 1.4 PCS + Correlator

- normal, normal_3: 단일 단계·저점수(1~3점)로 INFO. Layer 1 의 FP 가 여기서 걸러진다.
- normal_4: 앱 계열 가중치 0.5 로 3점, INFO. 단 이 처리는 "엔트리포인트 직계 자식의 drop-and-execute 는 덜 의심한다"는 가정에 기댄다(3장 한계 참고).
- 공격: 단일 단계 공격(abnormal_1, 2, 4, 6)은 SUSPICIOUS, 단계가 둘 이상인 공격(3, 5, 7, chain)은 ATTACK.
- ATTACK 기준만 쓰면 단일 단계 공격이 FN 이 된다. 그래서 탐지 판정 기준은 SUSPICIOUS 이상으로 두고 ATTACK 은 우선순위 지표로 쓴다.

## 2. PCS 에서 생길 수 있는 미탐 (FN)

| 경우 | 원인 | 보완 방향 |
|---|---|---|
| `set`(셸 내장)으로 환경변수 확인 | 내장 명령은 execve 가 없고 파일도 열지 않음 | syscall 기반으로는 관찰 불가. 이후 단계(유출, 토큰 사용)에서 잡아야 함 |
| 셸 내장 `[ -e ]`가 statx 를 쓰는 libc | Falco 0.45.2 이벤트 테이블에서 `statx`를 확인하지 못해 조건에 넣지 않음 | 드라이버가 statx 를 지원하면 `pcs_path_probe`에 추가 |
| 상대 경로 probe (`cd /root && ls .kube`) | `evt.arg.path`가 상대 경로로 남음 | `fs.path.*` 계열 해석 필드 또는 cwd 결합 검토 |
| 앱 프로세스 내부 RCE (셸 없이 앱이 직접 토큰을 읽음) | lineage 가 app 으로 판정되어 Informational | Layer 2 의 근본 한계. 앱별 "토큰을 읽을 이유가 있는가" allowlist 가 필요 |
| 메모리 실행 (`memfd_create`) | 쓰기 가능 경로에 파일이 없음 | `proc.is_exe_from_memfd` 조건 추가 가능 (0.45.2 필드 존재 확인) |
| 쓰기 가능 경로 목록 밖에 drop (`/www`, 앱 데이터 디렉터리) | 경로 목록 기반 | `proc.is_exe_upper_layer`가 일부 보완. tmpfs·볼륨에서는 효과 없음 |
| `find` 대신 `ls -R` 결과를 grep | Credential Search 는 인자 문자열 기반 | 검색 결과로 이어지는 open/stat 을 Probing 이 보완 |

## 3. 한계

1. **exec 디버깅과 공격의 구분은 정책 문제다.** 운영자가 `kubectl exec`로 토큰을 읽어도 PCS 는 공격과 같은 이벤트를 낸다.
   행위만으로는 둘을 구분할 정보가 없다. Category 3(Audit Log)의 exec 요청 사용자 정보와 결합해야 풀 수 있다.
2. **lineage 판정은 프로세스 트리 구조에 기대고 있다.** 엔트리포인트가 래퍼 스크립트를 거쳐 앱을 띄우면(PID 1 → sh → java) 앱의 자식은 pvpid 가 1 이 아니어서 exec 계열로 분류된다.
   워크로드별로 앱 프로세스 이름을 allowlist 로 관리해야 하고 워크로드가 바뀔 때마다 갱신 비용이 생긴다.
3. **exec 셸 판정에 쓰는 런타임 프로세스 이름 목록**(`pcs_runtime_procs`)은 containerd/runc 기준이다. CRI-O 나 다른 런타임에서는 목록을 다시 확인해야 한다.
4. **앱 계열 가중치 감소(0.5)는 양날이다.** normal_4 의 FP 를 줄이지만 앱 RCE 직후의 드로퍼도 같은 비율로 약해진다. 앱 계열 실행 이벤트에 다른 단계가 붙으면 보너스로 다시 올라가도록 설계했으나 단일 단계 드로퍼는 INFO 로 내려갈 수 있다.
5. **윈도우·임계값 민감도.** 윈도우가 짧으면 느린 공격(단계 사이 간격이 긴 공격)을 하나의 사건으로 묶지 못한다. 길면 같은 Pod 의 무관한 운영 작업이 공격 점수에 섞인다.
   `results/window_sensitivity.csv`에 윈도우 10~600초 결과를 함께 기록한다. runner 의 실행 간격(65초)보다 긴 윈도우에서는 이전 실행의 이벤트가 섞여 정상 실행이 SUSPICIOUS 로 올라가는 현상이 나타날 수 있다.
6. **stat 계열 syscall 수집 비용.** `newfstatat`, `lstat`은 호스트 전체에서 매우 빈번하다. 룰이 이 이벤트를 쓰면 Falco 가 커널에서 해당 syscall 을 모두 수집하므로 대규모 노드에서는 드롭(`n_drops`)이 생길 수 있다.
   단일 VM kind 환경에서만 검증했고 대규모 이벤트량에서의 성능은 확인하지 않았다.
7. **시뮬레이션 기반.** 공격 변형은 busybox 이미지 안에서 가능한 도구로 만들었다. 실제 공격 도구(정적 바이너리, 인터프리터 원라이너, 메모리 실행)의 다양성을 모두 반영하지 못한다.
8. **Pod 단위 상관분석.** 공격자가 여러 Pod 를 옮겨 다니며 단계를 나누면(정찰은 frontend, 토큰은 backend) 각 Pod 점수가 낮게 유지된다. Namespace·ServiceAccount 단위 집계가 다음 확장 방향이다.

## 4. 실측 결과와 분석의 차이

실측 조건: kind 3노드, Falco 0.45.2 (modern_ebpf), 14 시나리오 × 5회 = 70회 (공격 50, 정상 20), 실행 간격 65초, 상관분석 윈도우 60초.
PCS 룰은 커밋 `2165d85` 에서 동결했고 배포된 룰과 파일 해시가 같음을 `results/rules_freeze.txt` 에 기록했다.
로그는 실행마다 수집했다. 실행 중 kubelet 로그 회전이 2번 있었지만(`results/rotation.log`) 실행별 수집이라 유실 의심 실행은 0건이다(`results/collect_log.csv`).

### 4.1 구성별 결과 (`results/summary.md` 1장)

| 구성 | Precision | Recall | F1 | FPR |
|---|---|---|---|---|
| Baseline (PBL 6룰) | 0.75 | 0.30 | 0.43 | 0.25 |
| PCS L1 only | 0.71 | 1.00 | 0.83 | 1.00 |
| PCS Rules (L1+L2) | 0.77 | 1.00 | 0.87 | 0.75 |
| PCS + Correlator (≥SUSPICIOUS) | 1.00 | 0.90 | 0.95 | 0.00 |

1장의 예상과 같았던 부분은 다음과 같다.

- Baseline 은 확장 공격 5개(abnormal_4~7, chain)를 모두 놓쳤다. 원본 시나리오 3개만 잡았다.
- normal_3 의 운영자 `env` 가 기본 룰 4 에 걸려 Baseline FP 5건이 됐다.
- abnormal_7 의 공격 산출물은 기본 정상 룰에 `scenario=normal` 이벤트 10건(실행당 2건)으로 기록됐다. 위장 경로 문제가 재현됐다.
- normal_2 의 토큰 읽기는 L1 only 에서 FP 5/5 였다. L2 를 적용하자 모두 `PCS Credential File Read by App`(Informational) 으로만 분류됐다. lineage 가 FP 를 0/5 로 줄였다.
- PCS 룰 단독의 FP 15건(normal, normal_3, normal_4)은 상관분석기에서 모두 INFO 로 남았다. 단일 Notice 나 앱 계열 실행은 점수가 임계값에 못 미친다.

### 4.2 처음 본 시나리오 (held-out)

| 구성 | seen F1 | held-out 탐지 |
|---|---|---|
| Baseline | 0.50 | 0/10 |
| PCS Rules (L1+L2) | 0.84 | 10/10 |
| PCS + Correlator | 1.00 | 5/10 |

- **heldout_1 (토큰을 tail/awk/xxd/tar 로 읽기, `/proc/*/environ` 를 리다이렉션으로 읽기)**: PCS 가 5/5 모두 ATTACK 으로 판정했다. 경로 기반 Credential File Read 와 Probing 이 명령어 이름과 무관하게 동작했다. 행위 기반 설계가 일반화된다는 근거다.
- **heldout_2 (실행 방식 변형)**: PCS 룰 이벤트는 실행당 10건 있었지만 모두 `PCS Recon Command in App Container` 였다. 실행 단계 룰(Exec From Writable Path)은 한 번도 울리지 않았고 상관분석기는 5/5 INFO 로 판정했다. **held-out 에서 드러난 PCS 의 미탐이다.** 룰은 동결 원칙에 따라 수정하지 않았다.

heldout_2 에서 실행 룰을 피한 방식과 원인:

| 변형 | 왜 놓쳤나 |
|---|---|
| `sh < /tmp/.font-cache` | 스크립트 경로가 프로세스 인자에 없다. 룰은 `proc.args` 의 경로로 스크립트 실행을 판단한다 |
| `. /tmp/.font-cache` | 현재 셸이 source 하므로 새 execve 가 없다. 자식 `id`, `uname` 만 보인다 |
| `awk 'BEGIN{system(...)}'` | 실행 파일과 인자 모두 쓰기 가능 경로와 무관하다 |
| `hush /tmp/.font-cache` | `hush` 가 `pcs_interpreters` 목록에 없다. 인터프리터 이름 allowlist 의 누락이다 |
| `/tmp/.lib/id` (busybox 심볼릭 링크) | 룰이 보는 `proc.exepath` 가 링크를 해석한 `/bin/busybox` 다. 이미지 안의 파일이라 `is_exe_upper_layer` 도 거짓이다 |

이 결과의 의미:

- 실행 단계 탐지는 "어떤 파일이 실행되었나"에 의존한다. 파일이 인자나 실행 파일 경로로 드러나지 않으면 놓친다.
- 보완 방향은 두 가지다. 하나는 쓰기 가능 경로의 파일을 인터프리터가 **open(read)** 하는 이벤트를 실행 단계로 보는 것이다(`sh <`, `.`, `hush` 모두 해당). 다른 하나는 `proc.exe`(링크 이름)도 함께 검사하는 것이다.
- `awk system()` 처럼 경로가 전혀 없는 인라인 실행은 실행 룰로는 잡을 수 없다. 대신 Recon 이 Pod 에 쌓인다. Recon 은 같은 Pod 의 반복을 1회로 세므로 점수가 1 에 머물렀다. Recon 반복 횟수나 서로 다른 실행 방식 수를 점수에 반영하는 것이 상관분석기 쪽 보완 방향이다.
- 동결 후 이 수정을 하면 heldout_2 는 더 이상 held-out 이 아니다. 보완한 룰은 새 held-out 시나리오로 다시 검증해야 한다.

### 4.3 설계 가정 확인 (1~2장 체크리스트)

- **Credential Path Probing 실제 발생**: abnormal_1 에서 실행당 5건, abnormal_6 에서 4건, heldout_1 에서 4건 발생했다. busybox 의 존재 확인이 `pcs_path_probe` 의 syscall(newfstatat/stat/lstat/access) 범위 안에 있었다. 2장의 statx 우려는 이 이미지에서는 나타나지 않았다.
- **직접 실행 필드 값**: `./.kworker-update`(shebang 스크립트)는 `proc.exe=/bin/sh`, `proc.cmdline=.kworker-update ./.kworker-update`, `proc.cwd=/tmp/` 로 나왔다. 실행 파일은 `/bin/sh` 이므로 `pcs_writable_cwd` + `./` 인자 조건이 탐지를 맡았다. `/var/tmp/.cache/busybox` 는 `proc.exepath` 조건으로 잡혔다.
- **lineage 값**: exec 셸 자식은 `pvpid` 가 셸의 vpid 이고 앱(legit-sa-reader)은 `pvpid=1` 이다. 모든 exec 가 `tty=0` 이다 (스모크 보고와 같음).
- **normal_2**: 70회 실행 동안 `by App` 이외의 PCS 룰은 0건이다.
- **Falco 기본 룰셋**: `Drop and execute new binary`(abnormal_5, normal_4), `Execution from /dev/shm`(abnormal_5), `Search Private Keys or Passwords`(abnormal_6) 만 울렸다. 그 밖에 `Redirect STDOUT/STDIN to Network Connection in Container` 가 busybox httpd 헬스체크 때문에 3032건 발생했다. 이 룰은 판정에서 제외했고 건수만 알림 피로도 근거로 보고한다.

### 4.4 측정 중 찾아서 고친 것 (공개)

스모크 단계에서 고친 것이고 본 측정 전에 반영했다.

- k8s Pod 의 `/dev/shm` 은 noexec 다. 직접 실행 시나리오를 `/tmp` 로 옮겼다. `sh /dev/shm/x` 형태는 그대로 두었다.
- kind 의 runc 훅(`mount-product-files`)이 컨테이너 시작 때 Recon·Exec 룰에 걸렸다. `proc.cwd` 가 호스트의 containerd 작업 디렉터리인 경우를 `pcs_runtime_setup` 으로 제외했다.
- 스모크 데이터를 보고 넣은 조정이므로 seen 시나리오 결과에는 낙관적 편향이 있을 수 있다. held-out 결과(4.2)를 함께 봐야 하는 이유다.

### 4.5 윈도우 민감도

윈도우 10·30·60초 결과가 같았다. 120초부터 이전 실행 이벤트가 섞여 정상 실행 FP 가 생겼다(120초 FP 4, 600초 FP 10). 3장 5번의 예상과 같다. ATTACK 등급 Recall 은 윈도우를 늘리면 올라가지만 FP 가 같이 늘었다.
