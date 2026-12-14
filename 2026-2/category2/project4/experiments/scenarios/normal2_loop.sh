#!/usr/bin/env bash
# Normal-2: base normal requests in a loop with random 1-10 s waits (Online Boutique load generator default).
# Usage: normal2_loop.sh <duration_sec> <seed>
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
source "${HERE}/common.sh"

DURATION="${1:?duration_sec}"
SEED="${2:?seed}"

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
FE_WAITS="$(schedule "${SEED}")"
BE_WAITS="$(schedule "$((SEED + 100000))")"
echo "[normal2] duration=${DURATION}s seed=${SEED} frontend_rounds=$(wc -w <<<"${FE_WAITS}") backend_rounds=$(wc -w <<<"${BE_WAITS}")"

kubectl -n "${NS}" exec -c frontend "${FRONTEND}" -- sh -c "
for w in ${FE_WAITS}; do
  wget -qO- -T 5 http://backend >/dev/null 2>&1
  nslookup backend.${NS}.svc.cluster.local >/dev/null 2>&1
  wget -qO- -T 5 http://127.0.0.1/ >/dev/null 2>&1
  wget -qO- -T 1 http://backend >/dev/null 2>&1 || wget -qO- -T 5 http://backend >/dev/null 2>&1
  sleep \$w
done" &
FE_PID=$!

kubectl -n "${NS}" exec "${BACKEND}" -- sh -c "
for w in ${BE_WAITS}; do
  wget -qO- -T 5 http://db >/dev/null 2>&1
  sleep \$w
done" &
BE_PID=$!

trap 'kill "${FE_PID}" "${BE_PID}" 2>/dev/null; stop_leftover_loops' INT TERM
wait "${FE_PID}"; wait "${BE_PID}"
stop_leftover_loops
echo "[normal2] done"
