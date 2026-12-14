# 디스크 감시 공용 함수. install_lowdisk.sh / smoke_test.sh / runner.sh 가 source 한다.
#  - DISK_INTERVAL 초마다 df 결과를 pcs/results/disk.log 에 기록
#  - 남은 용량이 DISK_MIN_GB 미만이면 경고를 출력하고 감시 대상 스크립트(와 그 자식)를 TERM 으로 멈춘다
# 환경변수: DISK_PATH(기본 /var/lib/docker), DISK_MIN_GB(기본 5), DISK_INTERVAL(기본 30), DISK_LOG
_PCS_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DISK_PATH="${DISK_PATH:-/var/lib/docker}"
[[ -e "${DISK_PATH}" ]] || DISK_PATH="/"
DISK_MIN_GB="${DISK_MIN_GB:-5}"
DISK_INTERVAL="${DISK_INTERVAL:-30}"
DISK_LOG="${DISK_LOG:-${_PCS_LIB_DIR}/results/disk.log}"

disk_avail_gb() { df -P -B1G "${DISK_PATH}" | awk 'NR==2{print $4}'; }

disk_log_line() {  # $1 = 라벨
  local d; d="$(df -h "${DISK_PATH}" | awk 'NR==2{printf "size=%s used=%s avail=%s use=%s", $2, $3, $4, $5}')"
  mkdir -p "$(dirname "${DISK_LOG}")"
  echo "$(date '+%F %T') [$1] ${DISK_PATH} ${d}" >>"${DISK_LOG}"
}

# 시작 전 검사: 최소 용량(기본 DISK_MIN_GB) 미만이면 바로 실패
disk_require() {  # $1 = 필요 GB, $2 = 라벨
  local need="${1:-${DISK_MIN_GB}}" avail
  avail="$(disk_avail_gb)"
  disk_log_line "${2:-check}"
  if (( avail < need )); then
    echo "[disk] !!! 남은 용량 ${avail}G < 필요 ${need}G (${DISK_PATH}). 중단." >&2
    return 1
  fi
  echo "[disk] 남은 용량 ${avail}G (필요 ${need}G) OK"
}

disk_guard_start() {  # $1 = 라벨
  local label="${1:-run}" target=$$
  disk_log_line "${label}:start"
  (
    trap 'exit 0' TERM
    while kill -0 "${target}" 2>/dev/null; do
      sleep "${DISK_INTERVAL}" & wait $!
      kill -0 "${target}" 2>/dev/null || break
      disk_log_line "${label}"
      avail="$(disk_avail_gb)"
      if (( avail < DISK_MIN_GB )); then
        msg="[disk] !!! 남은 용량 ${avail}G < ${DISK_MIN_GB}G — ${label} 를 중단한다. (pcs/cleanup.sh 로 정리 가능)"
        echo "${msg}" >&2
        echo "$(date '+%F %T') ${msg}" >>"${DISK_LOG}"
        touch "$(dirname "${DISK_LOG}")/DISK_LOW"
        pkill -TERM -P "${target}" 2>/dev/null
        kill -TERM "${target}" 2>/dev/null
        exit 0
      fi
    done
  ) &
  DISK_GUARD_PID=$!
  trap 'disk_guard_stop' EXIT
  trap 'echo "[disk] 디스크 감시에 의해 중단됨 (${DISK_LOG})" >&2; exit 3' TERM
}

disk_guard_stop() {
  if [[ -n "${DISK_GUARD_PID:-}" ]]; then
    kill "${DISK_GUARD_PID}" 2>/dev/null || true
    DISK_GUARD_PID=""
    disk_log_line "stop"
  fi
}

# docker 그룹에 막 추가되어 현재 셸에 반영이 안 된 경우 sg 로 자기 자신을 다시 실행
ensure_docker_access() {  # "$0" "$@" 를 넘긴다
  if docker info >/dev/null 2>&1; then return 0; fi
  if id -nG "${USER}" | tr ' ' '\n' | grep -qx docker && [[ -z "${_PCS_SG_REEXEC:-}" ]]; then
    echo "[docker] 현재 셸에 docker 그룹이 반영되지 않아 sg docker 로 다시 실행한다."
    export _PCS_SG_REEXEC=1
    exec sg docker -c "$(printf '%q ' "$@")"
  fi
  echo "[docker] docker 에 접근할 수 없음. docker 그룹 확인 후 재로그인 필요." >&2
  exit 1
}
