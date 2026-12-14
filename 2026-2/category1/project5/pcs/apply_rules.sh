#!/usr/bin/env bash
# 기본 PBL 룰 + PCS 룰을 동시에 로드하도록 Falco Helm release 를 갱신하고 로드 에러를 확인한다.
# 멱등: 여러 번 실행해도 같은 상태가 된다.
set -euo pipefail

PCS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${PCS_DIR}/.." && pwd)"
FALCO_NS="${FALCO_NS:-falco}"
TIMEOUT="${TIMEOUT:-10m}"

"${PCS_DIR}/build_values.sh"

# 현재 설치된 차트 버전을 그대로 유지한다 (룰 적용 중에 Falco 버전이 바뀌지 않도록).
CHART_VERSION="${CHART_VERSION:-$(helm list -n "${FALCO_NS}" -o json 2>/dev/null \
  | python3 -c 'import json,sys; r=[x for x in json.load(sys.stdin) if x["name"]=="falco"]; print(r[0]["chart"].rsplit("-",1)[1] if r else "")')}"
VERSION_ARGS=()
if [[ -n "${CHART_VERSION}" ]]; then
  VERSION_ARGS=(--version "${CHART_VERSION}")
  echo "[apply] falco chart version 유지: ${CHART_VERSION}"
fi

# 드라이버를 강제할 때: DRIVER_KIND=modern_ebpf|ebpf|kmod ./pcs/apply_rules.sh
DRIVER_ARGS=()
if [[ -n "${DRIVER_KIND:-}" ]]; then
  DRIVER_ARGS=(--set "driver.kind=${DRIVER_KIND}")
  echo "[apply] driver.kind=${DRIVER_KIND}"
fi

helm repo add falcosecurity https://falcosecurity.github.io/charts >/dev/null 2>&1 || true
helm upgrade --install falco falcosecurity/falco \
  --namespace "${FALCO_NS}" --create-namespace "${VERSION_ARGS[@]}" "${DRIVER_ARGS[@]}" \
  --set tty=true \
  --set falco.json_output=true \
  --set falco.rule_matching=all \
  --values "${ROOT_DIR}/category1/falco-values.yaml" \
  --values "${PCS_DIR}/falco-values-pcs.yaml" \
  --wait --timeout "${TIMEOUT}"

# customRules ConfigMap 이 바뀌어도 Pod 가 자동 재시작되지 않는 경우가 있어 명시적으로 재시작
kubectl -n "${FALCO_NS}" rollout restart daemonset/falco
kubectl -n "${FALCO_NS}" rollout status daemonset/falco --timeout="${TIMEOUT}"
sleep 5

echo "[apply] 룰 로드 로그 확인"
LOGS="$(kubectl logs -n "${FALCO_NS}" -l app.kubernetes.io/name=falco -c falco --prefix --tail=-1 --max-log-requests=10 | grep -v '^\S* {"' || true)"
echo "${LOGS}" | grep -E "Loading rules|Loaded event sources|Enabled event sources|pcs_rules|pbl_rules" || true

if echo "${LOGS}" | grep -qiE "error|LOAD_ERR|Invalid|could not"; then
  echo "[apply] !!! 에러 의심 라인:" >&2
  echo "${LOGS}" | grep -iE "error|LOAD_ERR|Invalid|could not" >&2
  exit 1
fi
if echo "${LOGS}" | grep -qiE "warning|LOAD_"; then
  echo "[apply] 경고 라인 (로드는 성공):"
  echo "${LOGS}" | grep -iE "warning|LOAD_" | sort -u | head -40
fi
if ! echo "${LOGS}" | grep -q "pcs_rules.yaml"; then
  echo "[apply] !!! pcs_rules.yaml 로드 로그를 찾지 못함. 위 로그를 직접 확인할 것." >&2
  exit 1
fi
echo "[apply] OK: PBL + PCS 룰 로드 완료"
