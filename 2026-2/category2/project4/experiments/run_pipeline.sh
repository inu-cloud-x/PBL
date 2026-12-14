#!/usr/bin/env bash
# Full evaluation: [preprocess] -> DNS window -> detector -> simple rules -> scores, tables, figures.
# Usage: experiments/run_pipeline.sh [--raw DIR [--conns OUT]] [--results DIR]   (default input: data/connections)
# Env: PYTHON (default python3), FIG_PYTHON (Python with matplotlib, default PYTHON).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
PY="${PYTHON:-python3}"
FIG_PY="${FIG_PYTHON:-${PY}}"
RAW=""
CONNS=""
R="${HERE}/results"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --raw) RAW="$2"; shift 2 ;;
    --conns) CONNS="$2"; shift 2 ;;
    --results) R="$2"; shift 2 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
if [[ -n "${RAW}" ]]; then CONNS="${CONNS:-${RAW}/connections}"; else CONNS="${CONNS:-${HERE}/data/connections}"; fi

TRAIN=('normal_train_*' 'normal2_train_*')
EVAL=('normal_eval_*' 'normal1_eval_*' 'normal2_eval_*' 'normal3_eval_*' 'normal4_eval_*'
      'abnormal1_*' 'abnormal2_*' 'abnormal3_*'
      'attack1_*' 'attack2_*' 'attack2b_*' 'attack3_*' 'attack4_*' 'attack4b_*')
WINDOWS=(5 10 30)
# sensitivity: name and detect.py fit options (base: T 3.5, N 10)
SENSITIVITY=("t3.0:--t 3.0" "t4.0:--t 4.0" "n5:--max-n 5" "n20:--max-n 20")

D="${HERE}/detector"
mkdir -p "${R}/runs" "${R}/evaluation"
rm -rf "${R}/sensitivity" "${R}/tables"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT

# 1-2. connection records and the DNS window
if [[ -n "${RAW}" ]]; then
  train_labels=()
  for pat in "${TRAIN[@]}"; do
    for f in "${RAW}"/${pat}.jsonl "${RAW}"/${pat}.jsonl.gz; do
      [[ -e "${f}" && "${f}" != *".failed"* ]] && train_labels+=("$(basename "${f%.gz}" .jsonl)")
    done
  done
  [[ ${#train_labels[@]} -gt 0 ]] || { echo "no training captures in ${RAW}" >&2; exit 1; }
  "${PY}" -I "${D}/connections.py" preprocess "${RAW}" "${train_labels[@]}" --out "${CONNS}" > /dev/null
  "${PY}" -I "${D}/connections.py" dns-window --conns "${CONNS}" --labels "${TRAIN[@]}" --out "${R}/dns_window.json"
  "${PY}" -I "${D}/connections.py" preprocess "${RAW}" --out "${CONNS}" --dns-window-file "${R}/dns_window.json" \
    > "${TMP}/preprocess.log"
  head -1 "${TMP}/preprocess.log"
else
  "${PY}" -I "${D}/connections.py" dns-window --conns "${CONNS}" --labels "${TRAIN[@]}" --out "${R}/dns_window.json" \
    --check
fi

# 3. detector
"${PY}" -I "${D}/detect.py" fit --conns "${CONNS}" --labels "${TRAIN[@]}" --out "${R}/baseline.json"
"${PY}" -I "${D}/detect.py" run --baseline "${R}/baseline.json" --conns "${CONNS}" --labels "${EVAL[@]}" \
  --out "${R}/runs/detector.jsonl"
"${PY}" -I "${HERE}/evaluation/evaluate.py" score --results "${R}/runs/detector.jsonl" --conns "${CONNS}" \
  --labels "${EVAL[@]}" --name "Ours (T 3.5, N 10)" --out "${R}/evaluation/detector.json"

# 4. simple rules
"${PY}" -I "${HERE}/baseline/simple_rules.py" fit --conns "${CONNS}" --labels "${TRAIN[@]}" \
  --windows "${WINDOWS[@]}" --out "${R}/rule_thresholds.json"
for w in "${WINDOWS[@]}"; do
  "${PY}" -I "${HERE}/baseline/simple_rules.py" run --baseline "${R}/rule_thresholds.json" --conns "${CONNS}" \
    --labels "${EVAL[@]}" --window "${w}" --out "${R}/runs/rules_w${w}.jsonl"
  "${PY}" -I "${HERE}/evaluation/evaluate.py" score --results "${R}/runs/rules_w${w}.jsonl" --conns "${CONNS}" \
    --labels "${EVAL[@]}" --name "6-rule OR (window ${w} s)" --out "${R}/evaluation/rules_w${w}.json"
done

# 5. sensitivity refits, then tables
for spec in "${SENSITIVITY[@]}"; do
  name="${spec%%:*}"
  S="${R}/sensitivity/${name}"
  mkdir -p "${S}"
  # shellcheck disable=SC2086
  "${PY}" -I "${D}/detect.py" fit --conns "${CONNS}" --labels "${TRAIN[@]}" ${spec#*:} --out "${S}/baseline.json" \
    > /dev/null
  "${PY}" -I "${D}/detect.py" run --baseline "${S}/baseline.json" --conns "${CONNS}" --labels "${EVAL[@]}" \
    --out "${TMP}/${name}.jsonl" > /dev/null
  "${PY}" -I "${HERE}/evaluation/evaluate.py" score --results "${TMP}/${name}.jsonl" --conns "${CONNS}" \
    --labels "${EVAL[@]}" --name "sensitivity ${name}" --out "${S}/evaluation.json"
done
"${PY}" -I "${HERE}/evaluation/evaluate.py" tables --results-dir "${R}" --conns "${CONNS}" --train "${TRAIN[@]}" \
  --windows "${WINDOWS[@]}"

# 6. figures
if "${FIG_PY}" -I -c 'import matplotlib, numpy' 2>/dev/null; then
  MPLCONFIGDIR="${TMP}/mpl" "${FIG_PY}" -I "${HERE}/evaluation/figures.py" --results-dir "${R}" --conns "${CONNS}" \
    --train "${TRAIN[@]}"
else
  echo "# figures skipped: no matplotlib for ${FIG_PY} (pip install -r experiments/requirements.txt, or set FIG_PYTHON)"
fi
echo "# done: ${R}"
