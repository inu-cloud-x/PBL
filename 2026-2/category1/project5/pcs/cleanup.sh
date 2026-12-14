#!/usr/bin/env bash
# 실험 후 정리: kind 클러스터(노드 컨테이너와 그 볼륨), kind 노드 이미지, .generated 를 지운다.
# 다른 사용자의 컨테이너·이미지·볼륨은 건드리지 않는다.
#   --bins     install_lowdisk.sh 가 ~/.local/bin 에 새로 설치한 CLI(kind, kubectl, helm, cilium, hubble)도 삭제
#   --dry-run  지울 대상만 출력
set -euo pipefail
PCS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${PCS_DIR}/.." && pwd)"
source "${PCS_DIR}/lib_disk.sh"
ensure_docker_access "$0" "$@"
export PATH="${HOME}/.local/bin:${PATH}"

CLUSTER_NAME="${CLUSTER_NAME:-pbl-security}"
DRY=0; BINS=0
for a in "$@"; do
  case "$a" in
    --dry-run) DRY=1 ;;
    --bins) BINS=1 ;;
    *) echo "unknown option: $a" >&2; exit 2 ;;
  esac
done
run() { echo "+ $*"; [[ ${DRY} -eq 1 ]] || "$@"; }

disk_log_line "cleanup:before"
echo "[cleanup] 정리 전: $(df -h "${DISK_PATH}" | awk 'NR==2{print $4" avail"}')"

# 1) 클러스터. 노드 이미지는 클러스터를 지우기 전에 기록해 둔다.
NODE_IMAGES="$(docker ps -a --filter "label=io.x-k8s.kind.cluster=${CLUSTER_NAME}" --format '{{.Image}}' | sort -u)"
if command -v kind >/dev/null && kind get clusters 2>/dev/null | grep -qx "${CLUSTER_NAME}"; then
  run kind delete cluster --name "${CLUSTER_NAME}"
else
  echo "[cleanup] kind cluster ${CLUSTER_NAME} 없음"
fi

# 2) kind 노드 이미지: 이 클러스터가 쓰던 것만, 다른 컨테이너가 쓰지 않을 때만
for img in ${NODE_IMAGES} $(docker images 'kindest/node' --format '{{.Repository}}:{{.Tag}}'); do
  if [[ -n "$(docker ps -a --filter "ancestor=${img}" -q)" ]]; then
    echo "[cleanup] ${img} 는 다른 컨테이너가 사용 중이라 남김"
  else
    run docker rmi "${img}" || true
  fi
done

# 3) kind 가 만든 docker 네트워크 (다른 kind 클러스터가 없을 때만)
if docker network inspect kind >/dev/null 2>&1 && [[ -z "$(docker ps -a --filter network=kind -q)" ]]; then
  run docker network rm kind
fi

# 4) 생성 파일 (audit 로그 포함). results 는 남긴다.
[[ -d "${REPO_DIR}/.generated" ]] && run rm -rf "${REPO_DIR}/.generated"

# 5) (선택) CLI 바이너리
if [[ ${BINS} -eq 1 && -f "${PCS_DIR}/.installed_bins" ]]; then
  while read -r b; do [[ -f "$b" ]] && run rm -f "$b"; done <"${PCS_DIR}/.installed_bins"
  [[ ${DRY} -eq 1 ]] || rm -f "${PCS_DIR}/.installed_bins"
fi

disk_log_line "cleanup:after"
echo "[cleanup] 정리 후: $(df -h "${DISK_PATH}" | awk 'NR==2{print $4" avail"}')"
docker system df

cat <<'MSG'

[cleanup] 실험 전에 올린 inotify 한도를 원래 값으로 되돌리려면 (sudo, 한 줄씩):
  sudo sysctl -w fs.inotify.max_user_instances=128
  sudo sysctl -w fs.inotify.max_user_watches=65536
MSG
