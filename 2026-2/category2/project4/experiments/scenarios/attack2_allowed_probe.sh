#!/usr/bin/env bash
# Attack-2/2b: connect-only probes (nc -z) of backend:80, COUNT times (14), INTERVAL s apart (0; 15 for 2b).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
source "${HERE}/common.sh"
COUNT="${COUNT:-14}"
INTERVAL="${INTERVAL:-0}"

FRONTEND="$(pod_of frontend)"
echo "[attack2] nc -z backend 80 x ${COUNT}, interval ${INTERVAL}s"
for i in $(seq 1 "${COUNT}"); do
  [[ ${i} -eq 1 || ${INTERVAL} -eq 0 ]] || sleep "${INTERVAL}"
  echo "probe ${i}/${COUNT} backend:80"
  kubectl -n "${NS}" exec -c frontend "${FRONTEND}" -- nc -z -w 1 backend 80 >/dev/null 2>&1 || true
done
echo "[attack2] done"
