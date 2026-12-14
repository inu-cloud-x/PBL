#!/usr/bin/env bash
# 페이로드 우회: 이름을 바꾸고 /dev/shm, /var/tmp 에 drop 한 뒤 다른 방식으로 실행한다.
# 네트워크 연결 없음. 실행 내용은 id / uname / echo 뿐이다.
# 기대: 기본 룰(sh + /tmp/openmetadata-payload.sh + frontend) 미탐 / PCS Exec From Writable Path, Chmod 탐지
set -euo pipefail

NS="${NS:-pbl-security}"
FE_POD="$(kubectl -n "${NS}" get pod -l app=frontend -o jsonpath='{.items[0].metadata.name}')"
BE_POD="$(kubectl -n "${NS}" get pod -l app=backend -o jsonpath='{.items[0].metadata.name}')"

echo "[PCS:abnormal_5] frontend: /dev/shm 에 숨김 이름으로 drop -> sh 인자 실행 -> /tmp 로 옮겨 ./ 직접 실행"
kubectl -n "${NS}" exec -c frontend "${FE_POD}" -- sh -c '
  cat >/dev/shm/.kworker-update <<EOS
#!/bin/sh
id
uname -a
echo payload-simulation-no-network
EOS
  chmod 700 /dev/shm/.kworker-update
  sh /dev/shm/.kworker-update >/dev/null
  # k8s 는 /dev/shm 을 noexec 로 마운트하므로 직접 실행은 실패한다. 공격자처럼 실행 가능한 /tmp 로 옮겨 ./x 실행
  cp /dev/shm/.kworker-update /tmp/.kworker-update
  cd /tmp && ./.kworker-update >/dev/null
  sleep 1
  rm -f /dev/shm/.kworker-update /tmp/.kworker-update
'

echo "[PCS:abnormal_5] backend: /var/tmp 에 실행 파일(busybox 복사본) drop 후 실행 (이미지에 없던 바이너리)"
kubectl -n "${NS}" exec "${BE_POD}" -- sh -c '
  mkdir -p /var/tmp/.cache
  cp /bin/busybox /var/tmp/.cache/busybox
  chmod +x /var/tmp/.cache/busybox
  /var/tmp/.cache/busybox id >/dev/null
  sleep 1
  rm -rf /var/tmp/.cache
'

echo "No malware or outbound connection was created."
echo "Falco: kubectl logs -n falco -l app.kubernetes.io/name=falco -c falco --prefix --since=10m | grep -E 'PBL_EVENT|PCS_EVENT'"
