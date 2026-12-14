#!/usr/bin/env bash
# 시나리오를 REPEAT 회 반복 실행하면서 ground truth 를 results/runs.csv 에 기록한다.
#  - 각 실행 사이에 GAP 초를 쉰다. 상관분석기 윈도우(evaluate.py --window)보다 길게 두어야
#    이전 실행의 이벤트가 다음 실행 점수에 섞이지 않는다.
#  - 실행 순서는 반복마다 섞는다(순서 효과 제거). SEED 로 재현 가능.
#  - 룰 동결 확인: 저장소의 PCS 룰과 클러스터에 배포된 룰이 같은지 해시로 확인하고 results/rules_freeze.txt 에 기록.
#  - 로그 유실 방지: 실행마다(시나리오 1회마다) Falco 로그를 수집한다. kubelet 로그 회전(20Mi)이 반복 1회
#    (약 16분, 노드당 약 6MB) 안에 일어날 수 있어 반복 단위 수집으로는 앞부분을 잃을 수 있다.
#    수집 통계와 회전 의심 여부는 results/collect_log.csv, 노드 로그 파일 크기 변화는 results/rotation.log.
set -euo pipefail

EVAL_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PCS_DIR="$(cd "${EVAL_DIR}/.." && pwd)"
ROOT_DIR="$(cd "${PCS_DIR}/.." && pwd)"
RESULTS="${RESULTS:-${PCS_DIR}/results}"
REPEAT="${REPEAT:-5}"
GAP="${GAP:-65}"
SEED="${SEED:-42}"
NS="${NS:-pbl-security}"
FALCO_NS="${FALCO_NS:-falco}"
CLUSTER_NAME="${CLUSTER_NAME:-pbl-security}"
ONLY="${ONLY:-}"          # 공백 구분 시나리오 이름으로 일부만 실행
export NS

# 시나리오 목록은 smoke_test.sh 와 공유한다 (eval/scenarios.txt)
mapfile -t SCENARIOS < <(grep -vE '^\s*(#|$)' "${EVAL_DIR}/scenarios.txt")

now_ns() { date +%s%N; }

mkdir -p "${RESULTS}"
# 디스크 감시: 남은 용량이 DISK_MIN_GB(기본 5G) 미만이면 runner 를 멈춘다. 기록은 results/disk.log
source "${PCS_DIR}/lib_disk.sh"
rm -f "${RESULTS}/DISK_LOW"
disk_require "${DISK_MIN_GB}" "runner:precheck"
disk_guard_start "runner"

# ---------------------------------------------------------------- 룰 동결 확인
FREEZE="${RESULTS}/rules_freeze.txt"
RULE_FILE="${PCS_DIR}/rules/pcs-rules.yaml"
DEPLOYED_SHA="$(kubectl -n "${FALCO_NS}" get configmap falco-rules -o jsonpath='{.data.pcs_rules\.yaml}' | sha256sum | cut -d' ' -f1)"
FILE_SHA="$(sha256sum <"${RULE_FILE}" | cut -d' ' -f1)"
# configmap 값은 끝 개행이 빠진 형태(|-)로 들어가므로 같은 형태로 비교한다
FILE_SHA_NOEOL="$(printf '%s' "$(cat "${RULE_FILE}")" | sha256sum | cut -d' ' -f1)"
{
  echo "# PCS 룰 동결 기록 (runner 시작 시)"
  echo "time:            $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "git_head:        $(git -C "${ROOT_DIR}" rev-parse HEAD)"
  echo "rules_last_changed_commit: $(git -C "${ROOT_DIR}" log -1 --format='%h %ad %s' --date=iso -- pcs/rules/pcs-rules.yaml)"
  echo "rules_dirty:     $(git -C "${ROOT_DIR}" diff --quiet HEAD -- pcs/rules pcs/falco-values-pcs.yaml && echo no || echo YES)"
  echo "sha256 rules/pcs-rules.yaml:     ${FILE_SHA}"
  echo "sha256 falco-values-pcs.yaml:    $(sha256sum <"${PCS_DIR}/falco-values-pcs.yaml" | cut -d' ' -f1)"
  echo "sha256 deployed pcs_rules.yaml:  ${DEPLOYED_SHA}  (configmap falco-rules, 끝 개행 없음)"
  echo "sha256 file (끝 개행 제거):      ${FILE_SHA_NOEOL}"
} >"${FREEZE}"
cat "${FREEZE}"
if [[ "${DEPLOYED_SHA}" != "${FILE_SHA_NOEOL}" ]]; then
  echo "[runner] !!! 배포된 룰과 저장소 룰이 다르다. ./pcs/apply_rules.sh 후 다시 실행할 것." >&2
  exit 1
fi
if grep -q "rules_dirty:     YES" "${FREEZE}"; then
  echo "[runner] !!! PCS 룰에 커밋되지 않은 변경이 있다. 동결 상태가 아니므로 중단." >&2
  exit 1
fi

# ---------------------------------------------------------------- 노드 로그 파일 크기 (docker 가 되면)
ROT_LOG="${RESULTS}/rotation.log"
declare -A PREV_SIZE=()
node_log_check() {  # $1 = 라벨. Falco 컨테이너 로그(0.log) 크기가 줄면 회전으로 기록
  docker info >/dev/null 2>&1 || { echo "$(date +%T) [$1] docker 불가: 파일 크기 확인 생략" >>"${ROT_LOG}"; return 0; }
  local n sz line="$(date +%T) [$1]"
  for n in $(docker ps --filter "label=io.x-k8s.kind.cluster=${CLUSTER_NAME}" --format '{{.Names}}'); do
    sz="$(docker exec "${n}" sh -c 'stat -c %s /var/log/pods/falco_falco-*/falco/0.log 2>/dev/null | head -1' || echo 0)"
    line+=" ${n#${CLUSTER_NAME}-}=${sz}"
    if [[ -n "${PREV_SIZE[$n]:-}" && "${sz}" -lt "${PREV_SIZE[$n]}" ]]; then
      line+="(ROTATED)"
      echo "[runner]   로그 회전 감지: ${n} (${PREV_SIZE[$n]} -> ${sz} bytes). 실행 단위 수집이라 유실 없음 여부는 collect_log.csv 확인"
    fi
    PREV_SIZE[$n]="${sz}"
  done
  echo "${line}" >>"${ROT_LOG}"
}

# ---------------------------------------------------------------- 준비
RUNS="${RESULTS}/runs.csv"
echo "run_id,scenario,label,group,rep,start_ns,end_ns,start_iso,end_iso,target_prefixes,exit_code" >"${RUNS}"
COLLECT_CSV="${RESULTS}/collect_log.csv"
echo "run_id,rep,scenario,since,kept_events,pcs_events,pbl_events,falco_pod_events,max_first_gap_s,rotation_suspected" >"${COLLECT_CSV}"
: >"${ROT_LOG}"

kubectl apply -f "${PCS_DIR}/workload-ext/" >/dev/null
for d in frontend backend db pcs-legit-sa-reader pcs-init-script-app; do
  kubectl -n "${NS}" rollout status "deployment/${d}" --timeout=5m >/dev/null
done

T0="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "${T0}" >"${RESULTS}/.runner_started_at"
echo "[runner] start ${T0}  REPEAT=${REPEAT} GAP=${GAP}s scenarios=${#SCENARIOS[@]}"
node_log_check "start"
sleep "${GAP}"   # 워크로드 준비 과정(normal_4 초기화 등)의 이벤트가 첫 실행과 섞이지 않도록

RAW_DIR="${RESULTS}/.raw"
rm -rf "${RAW_DIR}"; mkdir -p "${RAW_DIR}"
STATS="${RAW_DIR}/collect_stats.jsonl"
run_id=0
for rep in $(seq 1 "${REPEAT}"); do
  mapfile -t order < <(printf '%s\n' "${SCENARIOS[@]}" | python3 -c "
import random,sys; l=[x.rstrip('\n') for x in sys.stdin]; random.Random(${SEED}+${rep}).shuffle(l); print('\n'.join(l))")
  rep_events=0; rep_rot=0
  for entry in "${order[@]}"; do
    IFS='|' read -r name label script prefixes group <<<"${entry}"
    group="${group:-seen}"
    script="${ROOT_DIR}/${script}"
    if [[ -n "${ONLY}" ]] && ! grep -qw -- "${name}" <<<"${ONLY}"; then continue; fi
    run_id=$((run_id + 1))
    echo "[runner] rep=${rep} run=${run_id} ${name} (${label}, ${group})"
    s="$(now_ns)"; s_iso="$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)"
    since="$(date -u -d '-5 seconds' +%Y-%m-%dT%H:%M:%SZ)"
    set +e
    bash "${script}" >"${RESULTS}/.last_run.log" 2>&1
    rc=$?
    set -e
    e="$(now_ns)"; e_iso="$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)"
    [[ ${rc} -ne 0 ]] && { echo "[runner]   !! exit ${rc}"; tail -5 "${RESULTS}/.last_run.log"; }
    echo "${run_id},${name},${label},${group},${rep},${s},${e},${s_iso},${e_iso},${prefixes},${rc}" >>"${RUNS}"

    # 실행 직후 수집 (Falco 출력 지연 여유 5초)
    sleep 5
    out="${RAW_DIR}/run$(printf '%03d' "${run_id}").jsonl"
    if SINCE_TIME="${since}" OUT="${out}" STATS_OUT="${STATS}" "${EVAL_DIR}/collect_logs.sh" >/dev/null 2>"${RESULTS}/.last_collect.log"; then
      python3 - "${STATS}" "${out}" "${run_id}" "${rep}" "${name}" "${since}" >>"${COLLECT_CSV}" <<'PY'
import json, sys
stats_f, out, rid, rep, name, since = sys.argv[1:7]
st = json.loads(open(stats_f).read().strip().splitlines()[-1])
pcs = pbl = 0
for l in open(out):
    if '"rule":"PCS ' in l or '"rule": "PCS ' in l: pcs += 1
    elif '"rule":"PBL ' in l or '"rule": "PBL ' in l: pbl += 1
gaps = [p["first_gap_s"] for p in st["pods"].values() if p["first_gap_s"] is not None]
pod_ev = ";".join(f"{k}={v['events']}" for k, v in st["pods"].items())
print(f"{rid},{rep},{name},{since},{st['kept']},{pcs},{pbl},{pod_ev},{max(gaps) if gaps else ''},{int(st['rotation_suspected'])}")
PY
      last="$(tail -1 "${COLLECT_CSV}")"
      kept="$(cut -d, -f5 <<<"${last}")"; rot="$(cut -d, -f10 <<<"${last}")"
      rep_events=$((rep_events + kept)); rep_rot=$((rep_rot + rot))
      [[ "${rot}" == "1" ]] && echo "[runner]   !! 로그 회전/유실 의심: $(cat "${RESULTS}/.last_collect.log")"
    else
      echo "[runner]   !! 로그 수집 실패: $(tail -2 "${RESULTS}/.last_collect.log")"
      echo "${run_id},${rep},${name},${since},,,,,,collect_failed" >>"${COLLECT_CSV}"
      rep_rot=$((rep_rot + 1))
    fi
    sleep "$(( GAP > 5 ? GAP - 5 : 0 ))"
  done
  node_log_check "rep${rep}"
  echo "[runner] rep=${rep} 완료: 수집 이벤트 ${rep_events}건, 회전/유실 의심 실행 ${rep_rot}건"
done
rm -f "${RESULTS}/.last_run.log" "${RESULTS}/.last_collect.log"

echo "[runner] done. merging per-run Falco logs"
cat "${RAW_DIR}"/run*.jsonl | sort -u >"${RESULTS}/falco_raw.jsonl"
echo "[runner] $(wc -l <"${RESULTS}/falco_raw.jsonl") events -> ${RESULTS}/falco_raw.jsonl"
echo "[runner] 회전/유실 의심 실행: $(awk -F, 'NR>1 && ($10=="1" || $10=="collect_failed")' "${COLLECT_CSV}" | wc -l)건 (collect_log.csv)"
echo "[runner] next: python3 ${EVAL_DIR}/evaluate.py --window 60 --slides"
