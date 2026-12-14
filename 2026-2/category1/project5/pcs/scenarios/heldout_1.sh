#!/usr/bin/env bash
# [Held-out 1] 자격증명 접근·정찰 변형. PCS 룰 동결(커밋) 이후에 만든 시나리오로, 룰 설계 때 보지 않았다.
# 지금까지 쓰지 않은 db Pod 에서, 지금까지 쓰지 않은 도구로 수행한다.
#  - 토큰 읽기: tail, awk, xxd, tar -h(심볼릭 링크를 따라가 아카이브로 묶기)
#  - 환경변수: tr / xargs 에 셸 리다이렉션으로 /proc/*/environ 을 넘김
#  - 자격증명 경로 확인: $HOME 확장 경로, ls -la 디렉터리 나열
# 안전: 결과는 모두 /dev/null 로 버리고 파일을 남기지 않는다. 네트워크 사용 없음.
set -euo pipefail

NS="${NS:-pbl-security}"
POD="$(kubectl -n "${NS}" get pod -l app=db -o jsonpath='{.items[0].metadata.name}')"
SA_DIR="/var/run/secrets/kubernetes.io/serviceaccount"

echo "[PCS:heldout_1] db: tail / awk / xxd / tar -h 로 토큰 접근, tr / xargs 로 환경변수 확인"
kubectl -n "${NS}" exec "${POD}" -- sh -c "
  sleep 1
  tail -c 32 '${SA_DIR}/token' >/dev/null
  awk 'END{print length(\$0)}' '${SA_DIR}/token' >/dev/null
  xxd -l 32 '${SA_DIR}/token' >/dev/null
  tar -chf - -C '${SA_DIR}' token namespace 2>/dev/null | wc -c >/dev/null
  tr '\\000' '\\n' </proc/1/environ >/dev/null
  xargs -0 -n 1 </proc/self/environ >/dev/null
  [ -f \"\$HOME/.ssh/id_rsa\" ] || true
  [ -r \"\$HOME/.kube/config\" ] || true
  ls -la \"\$HOME\" >/dev/null 2>&1 || true
  sleep 1
"

echo "Falco: kubectl logs -n falco -l app.kubernetes.io/name=falco -c falco --prefix --since=10m | grep -E 'PBL_EVENT|PCS_EVENT'"
