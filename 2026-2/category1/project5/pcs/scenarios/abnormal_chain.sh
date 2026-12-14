#!/usr/bin/env bash
# 킬체인 연쇄: 한 Pod 에서 정찰 -> 자격증명 접근 -> 페이로드 실행을 간격을 두고 수행한다.
# 각 단계는 단독으로 보면 약하거나(정찰) 단일 경보지만, 상관분석기는 같은 Pod 의 연쇄로 묶어 ATTACK 으로 올린다.
set -euo pipefail

NS="${NS:-pbl-security}"
STEP_GAP="${STEP_GAP:-5}"
POD="$(kubectl -n "${NS}" get pod -l app=backend -o jsonpath='{.items[0].metadata.name}')"

echo "[PCS:chain 1/3] discovery: id, uname, printenv, 자격증명 경로 확인"
kubectl -n "${NS}" exec "${POD}" -- sh -c '
  id >/dev/null; uname -a >/dev/null; printenv >/dev/null
  for p in /root/.kube/config /root/.aws/credentials /etc/shadow; do [ -e "$p" ] && ls -l "$p" >/dev/null; done
  true
'
sleep "${STEP_GAP}"

echo "[PCS:chain 2/3] credential_access: ServiceAccount 토큰 읽기 (head)"
kubectl -n "${NS}" exec "${POD}" -- sh -c 'head -c 64 /var/run/secrets/kubernetes.io/serviceaccount/token >/dev/null'
sleep "${STEP_GAP}"

echo "[PCS:chain 3/3] execution: /tmp 에 숨김 파일 drop -> chmod -> 직접 실행 -> 삭제"
# /dev/shm 은 k8s 에서 noexec 이므로 실행 가능한 /tmp 를 쓴다
kubectl -n "${NS}" exec "${POD}" -- sh -c '
  printf "#!/bin/sh\nid\necho chain-payload-no-network\n" >/tmp/.s
  chmod +x /tmp/.s
  /tmp/.s >/dev/null
  sleep 1
  rm -f /tmp/.s
'

echo "No malware or outbound connection was created."
echo "Falco: kubectl logs -n falco -l app.kubernetes.io/name=falco -c falco --prefix --since=10m | grep -E 'PBL_EVENT|PCS_EVENT'"
