#!/usr/bin/env bash
# Normal-1: restart frontend, backend and db (new Pod names and IPs), then the base normal scenario.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "${HERE}/../.." && pwd)"
source "${HERE}/common.sh"

echo "[normal1] rollout restart frontend backend db"
kubectl -n "${NS}" rollout restart deployment/frontend deployment/backend deployment/db
wait_ready
echo "[normal1] pods after restart:"
kubectl -n "${NS}" get pods -o wide
echo "[normal1] base normal scenario"
"${ROOT}/category2/normal.sh"
