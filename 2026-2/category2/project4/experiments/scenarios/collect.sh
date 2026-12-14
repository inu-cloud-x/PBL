#!/usr/bin/env bash
# Run every scenario in order, one Hubble capture each: training runs, then 5 interleaved evaluation rounds.
# Usage: experiments/scenarios/collect.sh [--dry-run] [raw_dir]   (default raw_dir: experiments/data/raw)
# Skips labels that already have <label>.meta.json (resume); stops on an empty capture or a failed command.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "${HERE}/../.." && pwd)"
source "${HERE}/common.sh"

DRY=0
if [[ "${1:-}" == "--dry-run" ]]; then DRY=1; shift; fi
RAW_DIR="${1:-${ROOT}/experiments/data/raw}"
CAPTURE="${ROOT}/experiments/capture.sh"
S="${HERE}"
C="${ROOT}/category2"

# ---- plan: label | estimated seconds | command
PLAN=()
add() { PLAN+=("$1|$2|$3"); }

# Training: normal only
add normal2_train_01 1800 "${S}/normal2_loop.sh 1800 1"
add normal2_train_02 1800 "${S}/normal2_loop.sh 1800 2"
for i in 01 02 03 04 05; do add "normal_train_${i}" 10 "${C}/normal.sh"; done

# Evaluation: 5 rounds (Normal-2: 3 per round in rounds 1-2, then 2)
n2=0
next_n2() { n2=$((n2 + 1)); printf -v L "normal2_eval_%02d" "${n2}"; add "${L}" 300 "${S}/normal2_loop.sh 300 $((100 + n2))"; }
for r in 1 2 3 4 5; do
  R="$(printf '%02d' "${r}")"
  add "normal_eval_${R}"  10  "${C}/normal.sh"
  add "abnormal1_${R}"    5   "${C}/abnormal_1.sh"
  next_n2
  add "attack2_${R}"      15  "${S}/attack2_allowed_probe.sh"
  add "abnormal2_${R}"    10  "${C}/abnormal_2.sh"
  add "normal1_eval_${R}" 90  "${S}/normal1_restart.sh"
  add "attack3_${R}"      15  "${S}/attack3_allowed_http.sh"
  next_n2
  add "abnormal3_${R}"    45  "${C}/abnormal_3.sh"
  add "attack2b_${R}"     225 "env INTERVAL=15 ${S}/attack2_allowed_probe.sh"
  if [[ ${r} -le 2 ]]; then next_n2; fi
  add "attack1_${R}"      670 "${S}/attack1_slow_portscan.sh"
  add "attack4_${R}"      20  "${S}/attack4_podip_http.sh"
  add "normal3_eval_${R}" 300 "${S}/normal3_concurrent.sh 300 $((300 + r))"
  add "attack4b_${R}"     225 "env INTERVAL=15 ${S}/attack4_podip_http.sh"
  add "normal4_eval_${R}" 330 "${S}/normal4_restart_under_load.sh 300 $((400 + r))"
done

OVERHEAD=12   # capture warm-up 3 s + tail 5 s + context snapshots
total=0
for item in "${PLAN[@]}"; do total=$((total + $(cut -d'|' -f2 <<<"${item}") + OVERHEAD)); done

if [[ ${DRY} -eq 1 ]]; then
  echo "raw_dir: ${RAW_DIR}"
  echo "runs: ${#PLAN[@]}   estimated total: $((total / 3600))h $(((total % 3600) / 60))m"
  i=0
  for item in "${PLAN[@]}"; do
    i=$((i + 1)); IFS='|' read -r label est cmd <<<"${item}"
    done_mark=""; [[ -f "${RAW_DIR}/${label}.meta.json" ]] && done_mark="(done)"
    printf '%3d  %-20s ~%5ss  %s %s\n' "${i}" "${label}" "${est}" "${cmd//${ROOT}\//}" "${done_mark}"
  done
  exit 0
fi

# ---- run
mkdir -p "${RAW_DIR}"
LOG="${RAW_DIR}/collect.log"
log() { echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) $*" | tee -a "${LOG}"; }

check_hubble() {
  hubble status >/dev/null 2>&1 || { log "STOP: hubble status failed (is 'cilium hubble port-forward' running?)"; exit 1; }
}

log "start: ${#PLAN[@]} runs, estimated $((total / 60)) min, raw_dir=${RAW_DIR}"
kubectl -n "${NS}" get pods >/dev/null || { log "STOP: kubectl cannot reach the cluster"; exit 1; }
check_hubble

for item in "${PLAN[@]}"; do
  IFS='|' read -r label est cmd <<<"${item}"
  if [[ -f "${RAW_DIR}/${label}.meta.json" ]]; then
    continue                                     # already done (resume)
  fi
  for f in "${RAW_DIR}/${label}".*; do           # leftovers of an interrupted run
    [[ -e "${f}" && "${f}" != *".failed."* ]] && mv "${f}" "${f/${label}./${label}.failed.}"
  done
  check_hubble
  wait_ready || { log "STOP: pods not ready before ${label}"; exit 1; }
  stop_leftover_loops
  log "run ${label} (~${est}s): ${cmd//${ROOT}\//}"
  # shellcheck disable=SC2086
  "${CAPTURE}" "${RAW_DIR}" "${label}" ${cmd} >>"${LOG}" 2>&1
  rc=$?
  lines=$(wc -l < "${RAW_DIR}/${label}.jsonl" 2>/dev/null || echo 0)
  exit_code=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["exit_code"])' \
              "${RAW_DIR}/${label}.meta.json" 2>/dev/null || echo "?")
  if [[ ${rc} -ne 0 || "${lines}" -eq 0 || "${exit_code}" != "0" ]]; then
    log "STOP: ${label} failed (capture rc=${rc}, flows=${lines}, command exit=${exit_code}); see ${label}.stdout.txt / ${label}.observe.err"
    [[ -f "${RAW_DIR}/${label}.meta.json" ]] && mv "${RAW_DIR}/${label}.meta.json" "${RAW_DIR}/${label}.failed.meta.json"
    exit 1
  fi
  log "ok  ${label}: flows=${lines}"
done
log "all runs finished"
