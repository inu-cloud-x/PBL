#!/usr/bin/env bash
# 디스크 여유가 적은 공용 서버용 설치 스크립트.
# 원본 install.sh 는 수정하지 않고 그 함수들을 그대로 불러 같은 순서로 실행한다. 바꾼 점은 세 가지다.
#  1) kind 클러스터 설정을 pcs/kind-config-lowdisk.yaml 로 교체 (DiskPressure eviction·image GC 비활성)
#  2) CLI 도구를 sudo 없이 ~/.local/bin 에 설치
#  3) inotify sysctl 을 privileged 컨테이너로 몰래 바꾸지 않고, 부족하면 sudo 명령을 안내하고 멈춤
#     (원본은 docker exec --privileged 로 호스트 sysctl 을 바꾼다. 공용 서버에서는 사용자가 직접 하도록 함)
# 실행 중 디스크를 감시하며 남은 용량이 DISK_MIN_GB(기본 5G) 아래로 떨어지면 멈춘다.
set -euo pipefail

PCS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${PCS_DIR}/.." && pwd)"
source "${PCS_DIR}/lib_disk.sh"
ensure_docker_access "$0" "$@"

export INSTALL_BIN_DIR="${INSTALL_BIN_DIR:-${HOME}/.local/bin}"
mkdir -p "${INSTALL_BIN_DIR}"
export PATH="${INSTALL_BIN_DIR}:${PATH}"
NEED_START_GB="${NEED_START_GB:-12}"
INOTIFY_MIN_INSTANCES="${INOTIFY_MIN_INSTANCES:-1024}"
INOTIFY_MIN_WATCHES="${INOTIFY_MIN_WATCHES:-524288}"

# ---- 원본 install.sh 의 함수 불러오기 (마지막 줄 main "$@" 만 제외) ----
# shellcheck disable=SC1090
source <(sed '/^main "\$@"$/d' "${REPO_DIR}/install.sh")
ROOT_DIR="${REPO_DIR}"                    # process substitution 으로 source 하면 BASH_SOURCE 가 달라 다시 지정
GENERATED_DIR="${REPO_DIR}/.generated"

# ---- 교체하는 함수 ----
create_cluster() {
  if kind get clusters | grep -qx "${CLUSTER_NAME}"; then
    log "kind cluster ${CLUSTER_NAME} already exists."
    return
  fi
  mkdir -p "${GENERATED_DIR}/audit-logs"
  write_audit_files                       # 원본 함수: audit-policy.yaml 생성
  sed "s#__GENERATED_DIR__#${GENERATED_DIR}#g" "${PCS_DIR}/kind-config-lowdisk.yaml" \
    >"${GENERATED_DIR}/kind-config-lowdisk.yaml"
  log "Creating kind cluster ${CLUSTER_NAME} with low-disk kubelet settings."
  kind create cluster --name "${CLUSTER_NAME}" --config "${GENERATED_DIR}/kind-config-lowdisk.yaml"
}

configure_kernel_limits() {
  local inst watch
  inst="$(cat /proc/sys/fs/inotify/max_user_instances)"
  watch="$(cat /proc/sys/fs/inotify/max_user_watches)"
  log "inotify: max_user_instances=${inst} max_user_watches=${watch}"
  if (( inst < INOTIFY_MIN_INSTANCES || watch < INOTIFY_MIN_WATCHES )); then
    cat >&2 <<MSG

[install] inotify 한도가 낮아 Falco/Cilium Pod 가 'too many open files' 로 실패할 수 있다.
[install] sudo 가 필요하므로 아래 두 줄을 직접 실행한 뒤 이 스크립트를 다시 실행할 것:
  sudo sysctl -w fs.inotify.max_user_instances=8192
  sudo sysctl -w fs.inotify.max_user_watches=524288
MSG
    exit 1
  fi
}

record_missing_bins() {
  local f="${PCS_DIR}/.installed_bins"
  for c in kind kubectl helm cilium hubble; do
    if ! command -v "${c}" >/dev/null 2>&1; then
      echo "${INSTALL_BIN_DIR}/${c}" >>"${f}"
    fi
  done
  [[ -f "${f}" ]] && sort -u -o "${f}" "${f}"
  return 0
}

lowdisk_main() {
  disk_require "${NEED_START_GB}" "install:precheck"
  configure_kernel_limits                 # 클러스터를 만들기 전에 먼저 확인
  disk_guard_start "install"
  prepare_host
  install_and_check_docker
  record_missing_bins
  install_kind_if_missing
  install_kubectl_if_missing
  install_helm_if_missing
  install_cilium_cli_if_missing
  install_hubble_cli_if_missing
  create_cluster
  install_cilium_and_hubble
  install_falco
  deploy_workload
  disk_log_line "install:done"
  df -h "${DISK_PATH}" | tail -1
  print_next_steps
  echo "[install] 정리: ${PCS_DIR}/cleanup.sh"
}

lowdisk_main
