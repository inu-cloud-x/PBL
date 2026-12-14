# RUNBOOK — 깨끗한 Ubuntu 22.04 VM 에서 PCS 실측까지

대상: Ubuntu 22.04 VM (4 vCPU, 8GB RAM, 30GB 디스크), sudo 가능한 일반 사용자, 인터넷 연결.
위에서부터 순서대로 복사해서 붙여 넣으면 된다. `#` 줄은 설명이다.

| 단계 | 소요 시간 (대략) |
|---|---|
| 0~1. 사전 요구사항, 드라이버 확인 | 5분 |
| 2~3. 코드 받기, install.sh | 15~25분 |
| 4. apply_rules.sh | 3분 |
| 5. smoke_test.sh | 6~8분 |
| 6. runner.sh 본 실행 | 약 85분 |
| 7. evaluate.py, 압축 | 2분 |

---

## 0. 사전 요구사항

```bash
# 패키지
sudo apt-get update
sudo apt-get install -y git curl tmux python3 python3-matplotlib

# 커널과 리소스 확인
uname -r                 # 22.04 기본 5.15 이상이면 OK
nproc                    # 4 이상
free -g | head -2        # total 7 이상
df -h ~ | tail -1        # Avail 20G 이상 권장

# kind + Cilium + Falco 를 함께 띄우면 inotify 한도가 모자라는 일이 잦다. 미리 올려 둔다.
sudo sysctl -w fs.inotify.max_user_instances=8192 fs.inotify.max_user_watches=524288
echo -e "fs.inotify.max_user_instances=8192\nfs.inotify.max_user_watches=524288" | sudo tee /etc/sysctl.d/99-pcs.conf
```

## 1. Falco 드라이버(modern_ebpf) 동작 조건 확인

modern_ebpf 는 커널 5.8 이상과 BTF 가 필요하다. 아래 두 줄이 모두 OK 면 된다.

```bash
[ -f /sys/kernel/btf/vmlinux ] && echo "BTF OK" || echo "BTF 없음 -> 9장 '드라이버 실패' 참고"
grep -E 'CONFIG_DEBUG_INFO_BTF=y' /boot/config-$(uname -r) && echo "CONFIG OK"
```

실제로 어떤 드라이버로 떴는지는 3단계 설치 후에 확인한다 (3단계 마지막 명령).

## 2. 코드 받기

둘 중 하나를 쓴다.

**A. GitHub fork 에서 clone (fork 에 push 한 뒤)**

```bash
cd ~
git clone https://github.com/yoojuneho/Practical-Cloud-Security-PBL.git
cd Practical-Cloud-Security-PBL
git checkout pcs-category1
```

**B. 연구실 서버에서 만든 bundle 파일 사용 (push 전)**

```bash
# 연구실 서버의 /home/dilab_user06/project/pcs-category1.bundle 을 VM 의 ~ 로 복사해 둔 상태에서
cd ~
git clone -b pcs-category1 pcs-category1.bundle Practical-Cloud-Security-PBL
cd Practical-Cloud-Security-PBL
```

확인:

```bash
git log --oneline -3          # PCS 커밋이 보여야 함
ls pcs/                       # rules, scenarios, eval ... 이 있어야 함
```

## 3. 테스트베드 설치 (원본 install.sh)

```bash
cd ~/Practical-Cloud-Security-PBL
./install.sh
```

처음 실행하면 Docker 설치 후 아래 메시지와 함께 **멈추는 것이 정상**이다.

```
[install] Docker was installed and <user> was added to the docker group.
[install] Log out and back in, then run ./install.sh again.
```

SSH 를 끊고 다시 접속한 뒤 한 번 더 실행한다.

```bash
exit
# (다시 SSH 접속)
cd ~/Practical-Cloud-Security-PBL
docker ps                     # permission denied 가 안 나와야 함
./install.sh                  # 15~25분
```

설치 확인:

```bash
kubectl get nodes                                  # 3개 모두 Ready
kubectl get pods -A | grep -vE 'Running|Completed' # 헤더 한 줄만 나오면 OK
kubectl -n falco get pods -o wide                  # falco-xxxxx 3개 Running (노드마다 1개)

# Falco 가 어떤 드라이버로 떴는지
kubectl logs -n falco -l app.kubernetes.io/name=falco -c falco --tail=-1 --max-log-requests=10 \
  | grep -iE "Opening .*source|modern|driver" | sort -u | head
# "Opening 'syscall' source with modern BPF probe" 가 보이면 modern_ebpf 로 동작 중
```

## 4. PCS 룰 적용

```bash
cd ~/Practical-Cloud-Security-PBL
mkdir -p pcs/results
./pcs/apply_rules.sh 2>&1 | tee pcs/results/apply_log.txt
```

성공 기준: 마지막 줄이 `[apply] OK: PBL + PCS 룰 로드 완료`.
실패하면 9장 '룰 로드 실패'를 본다.

## 5. 스모크 테스트 (본 실행 전 10분 점검)

```bash
./pcs/eval/smoke_test.sh
```

결과는 `pcs/results/smoke/` 에 저장된다. 보고서는 `pcs/results/smoke/report.md`.

### 통과 기준

`report.md` 맨 위 `판정` 이 **PASS** 면 바로 6단계로 간다. **CHECK NEEDED** 면 3절 "확인 필요 항목"을 본다.

| 확인 항목 | 기대 | 아니면 |
|---|---|---|
| 1절 표 `exit` 열 | 전부 0 | 해당 시나리오의 `pcs/results/smoke/<이름>.out` 확인 |
| 1절 공격 행 (abnormal_*) | 판정 OK (PCS 경보 1건 이상) | MISS 표시 행은 룰 조건 보정 필요 → smoke 폴더 전달 |
| 1절 abnormal_4~7, chain 의 `PBL 공격룰` | 0 (기본 룰 미탐이 설계 의도) | 0 이 아니어도 실패는 아님 |
| 1절 abnormal_7 의 `PBL 정상룰` | 1 이상 (기본 룰이 공격을 정상으로 기록) | — |
| 1절 normal_4 | `예상된 FP` | 다른 정상 행에 `FP` 가 있으면 전달 |
| 2절 lineage 표 | legit-sa-reader 행: `vpid=1` 또는 `pvpid=1`, 판정 app / exec 행: pname 이 runc·containerd-shim 계열 또는 pvpid≠1, 판정 exec / 결과 열 전부 OK | MISMATCH 나 `pvpid 없음`이 있으면 전달 |

CHECK NEEDED 이거나 애매하면 본 실행 전에 아래를 연구실 서버로 보내 준다.

```bash
tar czf ~/pcs-smoke-$(date +%m%d-%H%M).tar.gz -C ~/Practical-Cloud-Security-PBL pcs/results
```

## 6. 본 실행 (약 85분, SSH 가 끊겨도 계속 돌게)

### 방법 1: tmux (권장)

```bash
tmux new -s pcs
cd ~/Practical-Cloud-Security-PBL
REPEAT=5 GAP=65 ./pcs/eval/runner.sh 2>&1 | tee pcs/results/runner.log
# 실행이 시작되면 Ctrl-b 를 누르고 손을 뗀 뒤 d  → 세션에서 빠져나옴 (실행은 계속됨)
```

다시 붙기 / 진행 확인:

```bash
tmux attach -t pcs            # 다시 붙기 (빠져나올 때는 Ctrl-b d)
tail -f ~/Practical-Cloud-Security-PBL/pcs/results/runner.log   # 붙지 않고 로그만 보기
```

### 방법 2: nohup

```bash
cd ~/Practical-Cloud-Security-PBL
nohup env REPEAT=5 GAP=65 ./pcs/eval/runner.sh > pcs/results/runner.log 2>&1 &
echo $! > pcs/results/runner.pid
tail -f pcs/results/runner.log          # Ctrl-C 는 tail 만 끈다. runner 는 계속 돈다
```

### 진행 상황

- 로그에 `[runner] rep=1 run=1 ...` 형태로 60회가 찍힌다. 각 반복이 끝날 때 `[collect]` 줄이 나온다.
- 끝나면 `[runner] next: python3 .../evaluate.py` 가 나온다.
- 중간에 VM 이 재부팅되는 등 runner 가 죽으면 처음부터 다시 실행한다 (`runs.csv` 를 새로 쓴다).

## 7. 평가와 결과 압축

```bash
cd ~/Practical-Cloud-Security-PBL
python3 pcs/eval/evaluate.py --window 60 --slides
cat pcs/results/summary.md | head -40       # 6개 구성 전체 (부록)
cat pcs/results/slides/main_table.md        # 발표 본표 3개 구성
cat pcs/results/slides/lineage_slide.md     # lineage 슬라이드

tar czf ~/pcs-results-$(date +%m%d-%H%M).tar.gz -C ~/Practical-Cloud-Security-PBL pcs/results
ls -lh ~/pcs-results-*.tar.gz
```

이 tar.gz 를 연구실 서버의 `/home/dilab_user06/project/` 로 복사해 주면 이어서 분석한다.

```bash
# VM 에서 (연구실 서버 접속 정보는 본인 것으로)
scp ~/pcs-results-*.tar.gz <연구실서버계정>@<연구실서버주소>:/home/dilab_user06/project/
```

## 8. 다시 돌릴 때

```bash
# 룰만 고쳤을 때
./pcs/apply_rules.sh 2>&1 | tee pcs/results/apply_log.txt
./pcs/eval/smoke_test.sh

# 일부 시나리오만 반복
ONLY="abnormal_5 abnormal_6" REPEAT=2 GAP=65 ./pcs/eval/runner.sh
# 주의: runner 는 pcs/results/runs.csv 와 falco_raw.jsonl 을 덮어쓴다. 본 실행 결과는 먼저 압축해 둘 것.
```

---

## 9. 자주 나는 에러와 대처

### docker: permission denied

```
permission denied while trying to connect to the Docker daemon socket
```

docker 그룹 추가 후 아직 재로그인을 안 한 상태다.

```bash
id -nG | grep -w docker || echo "그룹 반영 안 됨"
exit                      # SSH 를 끊고 다시 접속. 급하면 현재 셸에서만: newgrp docker
```

### kind 클러스터 생성 실패 / Pod 가 `too many open files`

```bash
sudo sysctl -w fs.inotify.max_user_instances=8192 fs.inotify.max_user_watches=524288
kind delete cluster --name pbl-security
./install.sh
```

메모리가 모자라면(`free -g` 의 available 이 1G 미만) VM 메모리를 늘린다. 8GB 가 최소다.

### Falco 드라이버 실패 (falco Pod CrashLoopBackOff 또는 Init 에서 멈춤)

```bash
kubectl -n falco get pods
kubectl -n falco describe pod -l app.kubernetes.io/name=falco | tail -30
kubectl -n falco logs -l app.kubernetes.io/name=falco -c falco --tail=50 --max-log-requests=10
kubectl -n falco logs -l app.kubernetes.io/name=falco -c falco-driver-loader --tail=50 --max-log-requests=10 2>/dev/null
```

1. 먼저 modern_ebpf 를 강제한다.
   ```bash
   DRIVER_KIND=modern_ebpf ./pcs/apply_rules.sh
   ```
2. 1단계에서 `BTF 없음` 이었다면 modern_ebpf 는 동작하지 않는다. 커널 헤더를 깔고 kmod 를 쓴다.
   ```bash
   sudo apt-get install -y linux-headers-$(uname -r)
   DRIVER_KIND=kmod ./pcs/apply_rules.sh
   ```
3. 그래도 안 되면 위 로그 명령 출력을 파일로 저장해 전달한다.

`DRIVER_KIND` 를 썼다면 이후 `apply_rules.sh` 를 다시 돌릴 때도 같은 값을 붙여야 한다. 안 붙이면 차트 기본값으로 돌아간다.

### 룰 로드 실패 (apply_rules.sh 가 exit 1)

apply_rules.sh 가 에러 의심 라인을 출력하고 멈춘다. 흔한 형태:

```
LOAD_ERR_COMPILE_CONDITION ... filter_check called with nonexistent field proc.xxx
LOAD_ERR_COMPILE_CONDITION ... unknown event type xxx
```

- 문제 룰 파일은 `pcs/rules/pcs-rules.yaml` 하나다. 원본 PBL 룰은 건드리지 않았다.
- `pcs/results/apply_log.txt` 와 아래 출력을 함께 전달하면 룰을 고친다.
  ```bash
  kubectl logs -n falco -l app.kubernetes.io/name=falco -c falco --tail=-1 --max-log-requests=10 | grep -v '^{' > pcs/results/falco_startup.log
  ```
- 급하게 원상 복구하려면 install.sh 와 같은 옵션으로 원본 룰만 다시 적용한다 (`--reuse-values` 를 쓰면 PCS 룰이 남는다).
  ```bash
  VER=$(helm list -n falco -o json | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["chart"].rsplit("-",1)[1])')
  helm upgrade falco falcosecurity/falco -n falco --version "$VER" \
    --set tty=true --set falco.json_output=true --set falco.rule_matching=all \
    --values category1/falco-values.yaml --wait
  ```

### 이미지 pull 실패 (`ErrImagePull`, `toomanyrequests`)

Docker Hub 익명 pull 제한이다. VM 에서 받아 kind 노드에 넣는다.

```bash
docker pull busybox:1.36.1 && kind load docker-image busybox:1.36.1 --name pbl-security
docker pull curlimages/curl:8.11.1 && kind load docker-image curlimages/curl:8.11.1 --name pbl-security
```

### smoke_test 에서 시나리오 exit 가 0 이 아님

`pcs/results/smoke/<시나리오>.out` 에 kubectl 출력이 있다. 대부분 Pod 가 재시작 중이어서다.
`kubectl -n pbl-security get pods` 로 전부 Running 인지 확인하고 다시 실행한다.

---

## 10. 디스크 여유가 적은 공용 서버에서 실행 (install_lowdisk.sh)

VM 대신 docker 그룹 권한만 있는 공용 서버를 쓸 때의 경로다. 원본 `install.sh` 는 수정하지 않고 그 함수를 그대로 불러 같은 순서로 실행한다.

| 원본 install.sh | install_lowdisk.sh |
|---|---|
| kind 기본 kubelet 설정 | `pcs/kind-config-lowdisk.yaml`: evictionHard nodefs/imagefs 0%, imageGC 100/99, 컨테이너 로그 20Mi×3 |
| CLI 를 sudo 로 `/usr/local/bin` 에 설치 | `~/.local/bin` 에 설치 (sudo 불필요) |
| privileged 컨테이너로 호스트 inotify sysctl 변경 | 값만 확인하고 부족하면 sudo 명령을 안내하고 멈춤 |
| — | 디스크 감시: `pcs/results/disk.log` 에 30초마다 기록, 남은 용량 5G 미만이면 중단 |

```bash
# (sudo, 1회) inotify 한도
sudo sysctl -w fs.inotify.max_user_instances=8192
sudo sysctl -w fs.inotify.max_user_watches=524288

./pcs/install_lowdisk.sh          # 시작 전 12G 이상 필요
./pcs/apply_rules.sh 2>&1 | tee pcs/results/apply_log.txt
./pcs/eval/smoke_test.sh
tmux new -s pcs 'REPEAT=5 GAP=65 ./pcs/eval/runner.sh 2>&1 | tee pcs/results/runner.log'
./pcs/cleanup.sh                  # 실험 후. --bins 를 주면 ~/.local/bin 에 설치한 CLI 도 삭제

# (sudo) inotify 원래 값으로 복구
sudo sysctl -w fs.inotify.max_user_instances=128
sudo sysctl -w fs.inotify.max_user_watches=65536
```

디스크 사용 추정치 (`docker system df` 기준 증가분):

| 항목 | 압축 크기 | 디스크 사용(대략) |
|---|---|---|
| kindest/node:v1.31.0 (호스트 이미지) | 437MB | 약 1.1GB |
| 노드 3개 안의 이미지: cilium, falco(41MB), falcoctl(33MB), driver-loader 등 | 노드당 약 0.5GB | 노드당 약 1.3GB, 합 약 4GB |
| cilium-operator, hubble-relay/ui, coredns 등 | — | 약 0.3GB |
| busybox(2MB), curl(10MB), etcd·로그·audit | — | 약 0.5GB |
| **합계** | | **약 6GB, 설치 중 최대 약 8GB** |

감시 임계값은 `DISK_MIN_GB`(기본 5), 주기는 `DISK_INTERVAL`(기본 30초)로 바꿀 수 있다.
공용 서버에서는 Falco 가 호스트 전체 syscall 을 보기 때문에 `collect_logs.sh` 는 실험 네임스페이스(`pbl-security`) 이벤트만 저장한다.
