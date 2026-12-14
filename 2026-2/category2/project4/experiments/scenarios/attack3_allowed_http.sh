#!/usr/bin/env bash
# Attack-3: Attack-2 with an HTTP request (wget) instead of a connect-only probe.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
source "${HERE}/common.sh"
COUNT="${COUNT:-14}"
INTERVAL="${INTERVAL:-0}"

FRONTEND="$(pod_of frontend)"
echo "[attack3] wget http://backend x ${COUNT}, interval ${INTERVAL}s"
for i in $(seq 1 "${COUNT}"); do
  [[ ${i} -eq 1 || ${INTERVAL} -eq 0 ]] || sleep "${INTERVAL}"
  echo "request ${i}/${COUNT} backend:80"
  kubectl -n "${NS}" exec -c frontend "${FRONTEND}" -- wget -qO- -T 1 http://backend >/dev/null 2>&1 || true
done
echo "[attack3] done"
