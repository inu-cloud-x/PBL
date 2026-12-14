#!/usr/bin/env bash
# Attack-4/4b: HTTP requests to the backend Pod IP (no DNS lookup), COUNT times (14), INTERVAL s apart (0; 15 for 4b).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
source "${HERE}/common.sh"
COUNT="${COUNT:-14}"
INTERVAL="${INTERVAL:-0}"

FRONTEND="$(pod_of frontend)"
BACKEND_IP="$(pod_ip_of backend)"
echo "[attack4] wget http://${BACKEND_IP} (backend Pod IP) x ${COUNT}, interval ${INTERVAL}s"
for i in $(seq 1 "${COUNT}"); do
  [[ ${i} -eq 1 || ${INTERVAL} -eq 0 ]] || sleep "${INTERVAL}"
  echo "request ${i}/${COUNT} ${BACKEND_IP}:80"
  kubectl -n "${NS}" exec -c frontend "${FRONTEND}" -- wget -qO- -T 1 "http://${BACKEND_IP}" >/dev/null 2>&1 || true
done
echo "[attack4] done"
