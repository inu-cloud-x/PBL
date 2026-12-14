#!/usr/bin/env bash
# 본 실행(runner.sh, 약 80분) 전 사전 점검. 10분 안에 끝난다.
#  1) Falco Pod Running 여부, 룰 로드 에러(error / invalid / unknown field) 여부, pcs_rules.yaml 로드 여부
#  2) 시나리오 12개(기본 4 + 확장 8)를 각 1회 실행
#  3) 시나리오별 PBL_EVENT / PCS_EVENT 건수 표, 기대와 다른 시나리오 표시
#  4) lineage 확인: legit-sa-reader(앱) vs kubectl exec 셸 이벤트의 vpid / pvpid / pname 나란히 출력
# 결과: pcs/results/smoke/ (preflight.log, runs.csv, falco_smoke.jsonl, report.md)
#
# 옵션 환경변수
#   APPLY=1   점검 전에 apply_rules.sh 를 먼저 실행
#   GAP=15    시나리오 사이 대기(초)
set -uo pipefail

EVAL_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PCS_DIR="$(cd "${EVAL_DIR}/.." && pwd)"
ROOT_DIR="$(cd "${PCS_DIR}/.." && pwd)"
OUT="${OUT:-${PCS_DIR}/results/smoke}"
FALCO_NS="${FALCO_NS:-falco}"
NS="${NS:-pbl-security}"
GAP="${GAP:-15}"
export NS

mkdir -p "${OUT}"
source "${PCS_DIR}/lib_disk.sh"
rm -f "${PCS_DIR}/results/DISK_LOW"
disk_require "${DISK_MIN_GB}" "smoke:precheck" || exit 1
disk_guard_start "smoke"
PRE="${OUT}/preflight.log"
: >"${PRE}"
say() { echo "$*" | tee -a "${PRE}"; }
fail() { say "[smoke] FAIL: $*"; exit 1; }

# ---------------------------------------------------------------- 0. (선택) 룰 적용
if [[ "${APPLY:-0}" == "1" ]]; then
  say "[smoke] apply_rules.sh 실행"
  "${PCS_DIR}/apply_rules.sh" 2>&1 | tee -a "${PRE}" || fail "apply_rules.sh 실패"
fi

# ---------------------------------------------------------------- 1. Falco 상태
say "[smoke] 1/4 Falco Pod 상태"
kubectl -n "${FALCO_NS}" get pods -l app.kubernetes.io/name=falco -o wide 2>&1 | tee -a "${PRE}"
NOT_READY="$(kubectl -n "${FALCO_NS}" get pods -l app.kubernetes.io/name=falco \
  -o jsonpath='{range .items[*]}{.metadata.name} {.status.phase} {range .status.containerStatuses[*]}{.ready},{end}{"\n"}{end}' \
  | awk '$2!="Running" || $3 ~ /false/')"
N_PODS="$(kubectl -n "${FALCO_NS}" get pods -l app.kubernetes.io/name=falco --no-headers 2>/dev/null | wc -l)"
[[ "${N_PODS}" -ge 1 ]] || fail "Falco Pod 가 없음 (install.sh 확인)"
[[ -z "${NOT_READY}" ]] || fail "Running/Ready 가 아닌 Falco Pod: ${NOT_READY}"
say "[smoke]   OK: Falco Pod ${N_PODS}개 Running/Ready"

say "[smoke]   룰 로드 로그 검사"
FALCO_LOG="$(kubectl logs -n "${FALCO_NS}" -l app.kubernetes.io/name=falco -c falco --prefix --tail=-1 \
  --max-log-requests=10 2>&1 | grep -v '\] {"' )"
echo "${FALCO_LOG}" >"${OUT}/falco_startup.log"
ERR_LINES="$(echo "${FALCO_LOG}" | grep -iE 'error|invalid|unknown field|LOAD_ERR' || true)"
if [[ -n "${ERR_LINES}" ]]; then
  say "${ERR_LINES}"
  fail "Falco 로그에 룰 로드 에러 의심 라인이 있음 (${OUT}/falco_startup.log)"
fi
echo "${FALCO_LOG}" | grep -q 'pcs_rules.yaml' || fail "pcs_rules.yaml 로드 로그가 없음. ./pcs/apply_rules.sh 를 먼저 실행할 것"
echo "${FALCO_LOG}" | grep -q 'pbl_rules.yaml' || say "[smoke]   WARN: pbl_rules.yaml 로드 로그가 없음 (Baseline 비교 불가)"
WARN_LINES="$(echo "${FALCO_LOG}" | grep -iE 'warning|LOAD_' | sort -u | head -20 || true)"
[[ -n "${WARN_LINES}" ]] && { say "[smoke]   룰 경고 (로드는 성공):"; say "${WARN_LINES}"; }
say "[smoke]   OK: 룰 로드 에러 없음, pcs_rules.yaml 로드됨"

# ---------------------------------------------------------------- 2. 시나리오 1회씩
say "[smoke] 2/4 워크로드 준비"
kubectl apply -f "${PCS_DIR}/workload-ext/" >/dev/null || fail "workload-ext apply 실패"
for d in frontend backend db pcs-legit-sa-reader pcs-init-script-app; do
  kubectl -n "${NS}" rollout status "deployment/${d}" --timeout=5m >/dev/null || fail "deployment/${d} 준비 안 됨"
done
T0="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
sleep 5

RUNS="${OUT}/runs.csv"
echo "run_id,scenario,label,rep,start_ns,end_ns,start_iso,end_iso,target_prefixes,exit_code" >"${RUNS}"
run_id=0
while IFS='|' read -r name label script prefixes group; do
  [[ -z "${name}" || "${name}" == \#* ]] && continue
  run_id=$((run_id + 1))
  printf '[smoke]   (%2d) %-15s ' "${run_id}" "${name}" | tee -a "${PRE}"
  s="$(date +%s%N)"; s_iso="$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)"
  bash "${ROOT_DIR}/${script}" >"${OUT}/${name}.out" 2>&1
  rc=$?
  e="$(date +%s%N)"; e_iso="$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)"
  echo "exit=${rc} $(( (e - s) / 1000000000 ))s" | tee -a "${PRE}"
  echo "${run_id},${name},${label},1,${s},${e},${s_iso},${e_iso},${prefixes},${rc}" >>"${RUNS}"
  sleep "${GAP}"
done < <(grep -vE '^\s*(#|$)' "${EVAL_DIR}/scenarios.txt")

# ---------------------------------------------------------------- 3. 로그 수집 + 리포트
say "[smoke] 3/4 Falco 로그 수집"
sleep 5   # Falco 출력 지연 여유
SINCE_TIME="${T0}" OUT="${OUT}/falco_smoke.jsonl" \
  "${EVAL_DIR}/collect_logs.sh" | tee -a "${PRE}"

say "[smoke] 4/4 리포트"
python3 "${EVAL_DIR}/smoke_report.py" --runs "${RUNS}" --falco "${OUT}/falco_smoke.jsonl" --out "${OUT}/report.md"
rc=$?
say "[smoke] 결과: ${OUT}/report.md"
exit "${rc}"
