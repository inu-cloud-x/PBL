#!/usr/bin/env bash
# 정상 변형 3: 운영자 디버깅. exec 로 들어와 env, id, uname, ps, df 를 한 번씩 실행.
# 기대: Layer 1 의 Notice 룰(Environment Discovery, Recon)은 경보 = FP / 상관분석기는 단일 단계·저점수로 INFO 유지
set -euo pipefail

NS="${NS:-pbl-security}"
POD="$(kubectl -n "${NS}" get pod -l app=backend -o jsonpath='{.items[0].metadata.name}')"

echo "[PCS:normal_3] 운영자 디버깅 명령"
kubectl -n "${NS}" exec "${POD}" -- sh -c '
  env | grep -c UPSTREAM_SERVICE >/dev/null
  id
  uname -a
  ps
  df -h /
  cat /www/index.html
' >/dev/null

echo "Falco: kubectl logs -n falco -l app.kubernetes.io/name=falco -c falco --prefix --since=10m | grep -E 'PBL_EVENT|PCS_EVENT'"
