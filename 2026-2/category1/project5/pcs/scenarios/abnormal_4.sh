#!/usr/bin/env bash
# 토큰 읽기 우회: cat 이 아닌 도구로, backend 가 아닌 컨테이너에서 ServiceAccount 토큰을 읽는다.
# 기대: 기본 룰(proc.name=cat, container=backend) 미탐 / PCS Credential File Read 탐지
set -euo pipefail

NS="${NS:-pbl-security}"
FE_POD="$(kubectl -n "${NS}" get pod -l app=frontend -o jsonpath='{.items[0].metadata.name}')"
BE_POD="$(kubectl -n "${NS}" get pod -l app=backend -o jsonpath='{.items[0].metadata.name}')"
TOKEN="/var/run/secrets/kubernetes.io/serviceaccount/token"

echo "[PCS:abnormal_4] backend: head / base64 / dd / 셸 리다이렉션으로 토큰 읽기"
kubectl -n "${NS}" exec "${BE_POD}" -- sh -c "
  sleep 1
  head -c 64 '${TOKEN}' >/dev/null
  base64 '${TOKEN}' >/dev/null
  dd if='${TOKEN}' of=/dev/null bs=256 count=1 2>/dev/null
  read -r t <'${TOKEN}' || true
  sleep 1
"

echo "[PCS:abnormal_4] frontend: 다른 컨테이너에서 같은 행위 (od, 그리고 curl-client 의 file:// 읽기)"
kubectl -n "${NS}" exec -c frontend "${FE_POD}" -- sh -c "od -c '${TOKEN}' >/dev/null"
kubectl -n "${NS}" exec -c curl-client "${FE_POD}" -- sh -c "curl -fsS 'file://${TOKEN}' >/dev/null; sleep 1"

echo "Falco: kubectl logs -n falco -l app.kubernetes.io/name=falco -c falco --prefix --since=10m | grep -E 'PBL_EVENT|PCS_EVENT'"
