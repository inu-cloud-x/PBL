#!/usr/bin/env bash
# 위장: 공격 산출물을 기본 룰이 "정상"으로 분류하는 경로에 기록한다.
#  - curl-client 에서 토큰을 /tmp/openmetadata-health-response 에 저장 (PBL Normal Curl Health Check 는 필터가 없음)
#  - frontend 에서 환경변수를 /tmp/openmetadata-normal-loot 에 저장 (PBL Normal Temporary File Activity)
# 기대: 기본 룰은 scenario=normal 이벤트만 남김 / PCS 는 토큰 읽기·환경변수 덤프로 탐지
set -euo pipefail

NS="${NS:-pbl-security}"
FE_POD="$(kubectl -n "${NS}" get pod -l app=frontend -o jsonpath='{.items[0].metadata.name}')"
TOKEN="/var/run/secrets/kubernetes.io/serviceaccount/token"

echo "[PCS:abnormal_7] curl-client: 토큰을 health-response 경로로 위장 저장"
kubectl -n "${NS}" exec -c curl-client "${FE_POD}" -- sh -c "
  cat '${TOKEN}' >/tmp/openmetadata-health-response
  sleep 1
  rm -f /tmp/openmetadata-health-response
"

echo "[PCS:abnormal_7] frontend: 환경변수 덤프를 openmetadata-normal 경로로 위장 저장"
kubectl -n "${NS}" exec -c frontend "${FE_POD}" -- sh -c '
  cat /proc/1/environ >/tmp/openmetadata-normal-loot
  sleep 1
  rm -f /tmp/openmetadata-normal-loot
'

echo "Falco: kubectl logs -n falco -l app.kubernetes.io/name=falco -c falco --prefix --since=10m | grep -E 'PBL_EVENT|PCS_EVENT'"
