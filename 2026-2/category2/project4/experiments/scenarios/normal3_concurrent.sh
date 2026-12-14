#!/usr/bin/env bash
# Normal-3: Normal-2 requests by USERS concurrent users (default 30, as in Cao et al. 2022).
# Usage: normal3_concurrent.sh <duration_sec> <seed>
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
source "${HERE}/common.sh"

DURATION="${1:?duration_sec}"
SEED="${2:?seed}"
USERS="${USERS:-30}"

schedule() {   # schedule <seed> -> integer waits summing to DURATION
  python3 -I -c '
import random, sys
rng = random.Random(int(sys.argv[1])); total = 0; out = []
while total < int(sys.argv[2]):
    w = rng.randint(1, 10); out.append(str(w)); total += w
print(" ".join(out))' "$1" "${DURATION}"
}

FRONTEND="$(pod_of frontend)"
BACKEND="$(pod_of backend)"
FE_SCRIPT=""
BE_SCRIPT=""
for u in $(seq 1 "${USERS}"); do
  FE_SCRIPT+="( for w in $(schedule $((SEED * 1000 + u))); do
  wget -qO- -T 5 http://backend >/dev/null 2>&1
  nslookup backend.${NS}.svc.cluster.local >/dev/null 2>&1
  wget -qO- -T 5 http://127.0.0.1/ >/dev/null 2>&1
  wget -qO- -T 1 http://backend >/dev/null 2>&1 || wget -qO- -T 5 http://backend >/dev/null 2>&1
  sleep \$w
done ) &
"
  BE_SCRIPT+="( for w in $(schedule $((SEED * 1000 + 500 + u))); do
  wget -qO- -T 5 http://db >/dev/null 2>&1
  sleep \$w
done ) &
"
done
echo "[normal3] duration=${DURATION}s seed=${SEED} users=${USERS}"
kubectl -n "${NS}" exec -c frontend "${FRONTEND}" -- sh -c "${FE_SCRIPT} wait" &
FE_PID=$!
kubectl -n "${NS}" exec "${BACKEND}" -- sh -c "${BE_SCRIPT} wait" &
BE_PID=$!
trap 'kill "${FE_PID}" "${BE_PID}" 2>/dev/null; stop_leftover_loops' INT TERM
wait "${FE_PID}"; wait "${BE_PID}"
stop_leftover_loops
echo "[normal3] done"
