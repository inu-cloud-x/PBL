#!/usr/bin/env bash
# Normal-4: backend restart at RESTART_AT s (default 120) while Normal-2 requests keep running.
# Usage: normal4_restart_under_load.sh <duration_sec> <seed>
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
source "${HERE}/common.sh"

DURATION="${1:?duration_sec}"
SEED="${2:?seed}"
RESTART_AT="${RESTART_AT:-120}"

schedule() {   # schedule <seed> <duration> -> integer waits summing to duration
  python3 -I -c '
import random, sys
rng = random.Random(int(sys.argv[1])); total = 0; out = []
while total < int(sys.argv[2]):
    w = rng.randint(1, 10); out.append(str(w)); total += w
print(" ".join(out))' "$1" "$2"
}
backend_loop() {   # backend_loop <pod> <seed> <duration>
  kubectl -n "${NS}" exec "$1" -- sh -c "
for w in $(schedule "$2" "$3"); do
  wget -qO- -T 5 http://db >/dev/null 2>&1
  sleep \$w
done" || true        # ends when the Pod is replaced
}

FRONTEND="$(pod_of frontend)"
OLD_BACKEND="$(pod_of backend)"
START=$(date +%s)
echo "[normal4] duration=${DURATION}s seed=${SEED} restart backend at ${RESTART_AT}s"
kubectl -n "${NS}" exec -c frontend "${FRONTEND}" -- sh -c "
for w in $(schedule "${SEED}" "${DURATION}"); do
  wget -qO- -T 5 http://backend >/dev/null 2>&1
  nslookup backend.${NS}.svc.cluster.local >/dev/null 2>&1
  wget -qO- -T 5 http://127.0.0.1/ >/dev/null 2>&1
  wget -qO- -T 1 http://backend >/dev/null 2>&1 || wget -qO- -T 5 http://backend >/dev/null 2>&1
  sleep \$w
done" &
FE_PID=$!
backend_loop "${OLD_BACKEND}" $((SEED + 100000)) "${DURATION}" &
BE1_PID=$!
trap 'kill "${FE_PID}" "${BE1_PID}" 2>/dev/null; stop_leftover_loops' INT TERM

sleep "${RESTART_AT}"
echo "[normal4] rollout restart deployment/backend at $(( $(date +%s) - START ))s"
kubectl -n "${NS}" rollout restart deployment/backend
wait_ready
NEW_BACKEND="$(pod_of backend)"
LEFT=$(( DURATION - ($(date +%s) - START) ))
echo "[normal4] backend ${OLD_BACKEND} -> ${NEW_BACKEND}, ${LEFT}s left"
wait "${BE1_PID}" || true
if [[ ${LEFT} -gt 0 ]]; then backend_loop "${NEW_BACKEND}" $((SEED + 200000)) "${LEFT}"; fi
wait "${FE_PID}"
stop_leftover_loops
echo "[normal4] done"
