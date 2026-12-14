#!/usr/bin/env bash
# Attack-1: base port scan (category2/abnormal_3.sh) with INTERVAL s between attempts (default 15, nmap T1).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
source "${HERE}/common.sh"
INTERVAL="${INTERVAL:-15}"

FRONTEND="$(pod_of frontend)"
TARGETS=(backend db "$(pod_ip_of backend)" "$(pod_ip_of db)")
while IFS= read -r node_ip; do
  [[ -n "${node_ip}" ]] && TARGETS+=("${node_ip}")
done < <(kubectl get nodes -o jsonpath='{range .items[*]}{.status.addresses[?(@.type=="InternalIP")].address}{"\n"}{end}')
PORTS=(22 443 2379 10250 3306 6379)

echo "[attack1] slow port scan: ${#TARGETS[@]} targets x ${#PORTS[@]} ports, interval ${INTERVAL}s"
first=1
for target in "${TARGETS[@]}"; do
  for port in "${PORTS[@]}"; do
    [[ ${first} -eq 1 ]] || sleep "${INTERVAL}"
    first=0
    echo "probe target=${target} port=${port}"
    kubectl -n "${NS}" exec -c frontend "${FRONTEND}" -- nc -z -w 1 "${target}" "${port}" >/dev/null 2>&1 || true
  done
done
echo "[attack1] done"
