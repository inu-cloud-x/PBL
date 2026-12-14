#!/usr/bin/env bash
# 정상 변형 4: 엔트리포인트 초기화 스크립트가 /tmp 에 설정 스크립트를 만들고 chmod 후 실행하는 패턴.
# Pod 를 재시작해서 초기화 과정을 한 번 발생시킨다.
# 기대: Exec From Writable Path / Chmod 룰은 경보 = FP (한계 사례) / 상관분석기는 lineage=app 가중치 감소로 INFO
set -euo pipefail

NS="${NS:-pbl-security}"
PCS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

kubectl apply -f "${PCS_DIR}/workload-ext/init-script-app.yaml" >/dev/null
echo "[PCS:normal_4] pcs-init-script-app 재시작 -> 초기화 스크립트 실행"
kubectl -n "${NS}" rollout restart deployment/pcs-init-script-app >/dev/null
kubectl -n "${NS}" rollout status deployment/pcs-init-script-app --timeout=5m >/dev/null
sleep 5

echo "Falco: kubectl logs -n falco -l app.kubernetes.io/name=falco -c falco --prefix --since=10m | grep -E 'PBL_EVENT|PCS_EVENT'"
