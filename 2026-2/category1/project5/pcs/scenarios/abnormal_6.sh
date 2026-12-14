#!/usr/bin/env bash
# 정찰 우회: env 대신 printenv, /proc/1 대신 /proc/self, cat 대신 strings, 자격증명 검색과 존재 확인.
# 기대: 기본 룰(env 또는 cat /proc/1/environ, backend) 미탐 / PCS Environment Discovery, Probing, Search 탐지
set -euo pipefail

NS="${NS:-pbl-security}"
FE_POD="$(kubectl -n "${NS}" get pod -l app=frontend -o jsonpath='{.items[0].metadata.name}')"
BE_POD="$(kubectl -n "${NS}" get pod -l app=backend -o jsonpath='{.items[0].metadata.name}')"

echo "[PCS:abnormal_6] backend: printenv, /proc/self/environ, strings /proc/1/environ"
kubectl -n "${NS}" exec "${BE_POD}" -- sh -c '
  sleep 1
  printenv >/dev/null
  cat /proc/self/environ >/dev/null
  strings /proc/1/environ >/dev/null
  sleep 1
'

echo "[PCS:abnormal_6] frontend: 자격증명 경로 검색과 존재 확인 (stat / test / 실패한 cat)"
kubectl -n "${NS}" exec -c frontend "${FE_POD}" -- sh -c '
  find / -maxdepth 4 \( -name "*.kube*" -o -name "id_rsa*" -o -name "credentials" \) 2>/dev/null >/dev/null || true
  stat /etc/shadow >/dev/null 2>&1 || true
  test -r /root/.aws/credentials || true
  cat /root/.kube/config 2>/dev/null >/dev/null || true
  sleep 1
'

echo "Falco: kubectl logs -n falco -l app.kubernetes.io/name=falco -c falco --prefix --since=10m | grep -E 'PBL_EVENT|PCS_EVENT'"
