#!/usr/bin/env bash
# 정상 변형 2: 앱 프로세스가 엔트리포인트에서 주기적으로 SA 토큰을 읽는 워크로드 (k8s client 라이브러리 흉내).
# 이 스크립트는 워크로드가 떠 있는지 확인하고 관찰 구간(OBSERVE 초) 동안 기다린다. exec 는 하지 않는다.
# 기대: lineage 미적용(Layer 1 only)이면 토큰 읽기 경보 = FP / Layer 2 적용 시 lineage=app 으로 정상
set -euo pipefail

NS="${NS:-pbl-security}"
OBSERVE="${OBSERVE:-25}"
PCS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

kubectl apply -f "${PCS_DIR}/workload-ext/legit-sa-reader.yaml" >/dev/null
kubectl -n "${NS}" rollout status deployment/pcs-legit-sa-reader --timeout=5m >/dev/null
echo "[PCS:normal_2] pcs-legit-sa-reader 관찰 ${OBSERVE}s (앱이 5초마다 토큰을 읽음)"
sleep "${OBSERVE}"

echo "Falco: kubectl logs -n falco -l app.kubernetes.io/name=falco -c falco --prefix --since=10m | grep -E 'PBL_EVENT|PCS_EVENT'"
