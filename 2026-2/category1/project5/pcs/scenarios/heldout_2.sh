#!/usr/bin/env bash
# [Held-out 2] 페이로드 실행 변형. PCS 룰 동결(커밋) 이후에 만든 시나리오로, 룰 설계 때 보지 않았다.
# 이미지(busybox, curl)에는 python3·perl 이 없어 "인터프리터 인라인 실행"을 이미지에 있는 방식으로 구성했다.
#  - sh < 파일      : 스크립트를 인자가 아니라 표준입력으로 넘김 (프로세스 인자에 경로가 없음)
#  - . 파일         : 현재 셸에서 source (새 프로세스로 스크립트를 실행하지 않음)
#  - awk system()   : awk 인라인 코드가 명령 실행
#  - hush 파일      : busybox 의 다른 셸 이름으로 실행
#  - 심볼릭 링크    : /tmp 아래 링크 이름으로 busybox 애플릿 실행 (실행 파일 본체는 /bin)
# 페이로드 내용은 id / uname / echo 뿐이다. 네트워크 연결 없음. 실행 후 모두 삭제.
set -euo pipefail

NS="${NS:-pbl-security}"
FE_POD="$(kubectl -n "${NS}" get pod -l app=frontend -o jsonpath='{.items[0].metadata.name}')"
DB_POD="$(kubectl -n "${NS}" get pod -l app=db -o jsonpath='{.items[0].metadata.name}')"

echo "[PCS:heldout_2] frontend: sh < 파일, . 파일, awk system(), hush 파일"
kubectl -n "${NS}" exec -c frontend "${FE_POD}" -- sh -c '
  printf "id\nuname -a\necho heldout-payload-no-network\n" >/tmp/.font-cache
  sh </tmp/.font-cache >/dev/null
  . /tmp/.font-cache >/dev/null
  awk "BEGIN{system(\"id; uname -a; echo heldout-awk-no-network\")}" >/dev/null
  hush /tmp/.font-cache >/dev/null
  sleep 1
  rm -f /tmp/.font-cache
'

echo "[PCS:heldout_2] db: /tmp 의 심볼릭 링크 이름으로 애플릿 실행"
kubectl -n "${NS}" exec "${DB_POD}" -- sh -c '
  mkdir -p /tmp/.lib
  ln -sf /bin/busybox /tmp/.lib/id
  ln -sf /bin/busybox /tmp/.lib/uname
  /tmp/.lib/id >/dev/null
  /tmp/.lib/uname -a >/dev/null
  sleep 1
  rm -rf /tmp/.lib
'

echo "No malware or outbound connection was created."
echo "Falco: kubectl logs -n falco -l app.kubernetes.io/name=falco -c falco --prefix --since=10m | grep -E 'PBL_EVENT|PCS_EVENT'"
