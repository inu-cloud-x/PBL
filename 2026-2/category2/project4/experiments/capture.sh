#!/usr/bin/env bash
# Capture Hubble flows (JSON) while running one scenario, and record label metadata.
# Usage: experiments/capture.sh <raw_dir> <label> <command...>
# Writes <label>.jsonl, .meta.json, .stdout.txt and context snapshots; needs `cilium hubble port-forward`.
set -euo pipefail

RAW_DIR="$1"; LABEL="$2"; shift 2
NS="${NS:-pbl-security}"
PRE_SEC="${PRE_SEC:-3}"    # observer warm-up before the command starts
POST_SEC="${POST_SEC:-5}"  # keep capturing after the command (retransmits, FINs)

mkdir -p "${RAW_DIR}"
write_context() {
  {
    echo "# captured_at: $(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)"
    echo "## nodes"; kubectl get nodes -o wide
    echo "## pods"; kubectl -n "${NS}" get pods -o wide --show-labels
    echo "## services"; kubectl -n "${NS}" get svc -o wide
    echo "## kube-system services"; kubectl -n kube-system get svc -o wide
    echo "## default services"; kubectl -n default get svc -o wide
  } > "$1" 2>&1
}
[[ -f "${RAW_DIR}/context.txt" ]] || write_context "${RAW_DIR}/context.txt"
# per-run snapshots before and after (Pod IPs change on restart)
write_context "${RAW_DIR}/${LABEL}.context.txt"

hubble observe --namespace "${NS}" --follow -o json > "${RAW_DIR}/${LABEL}.jsonl" 2>"${RAW_DIR}/${LABEL}.observe.err" &
OBS_PID=$!
trap 'kill ${OBS_PID} 2>/dev/null || true' EXIT
sleep "${PRE_SEC}"

START="$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)"
set +e
"$@" > "${RAW_DIR}/${LABEL}.stdout.txt" 2>&1
RC=$?
set -e
END="$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)"

sleep "${POST_SEC}"
# observer already gone = truncated capture
OBS_ALIVE=1
kill -0 "${OBS_PID}" 2>/dev/null || OBS_ALIVE=0
kill "${OBS_PID}" 2>/dev/null || true
wait "${OBS_PID}" 2>/dev/null || true
trap - EXIT
write_context "${RAW_DIR}/${LABEL}.context_after.txt"

CMD_JSON="$(printf '%s\n' "$*" | python3 -I -c 'import json,sys; print(json.dumps(sys.stdin.read().strip()))')"
cat > "${RAW_DIR}/${LABEL}.meta.json" <<JSON
{"label": "${LABEL}", "command": ${CMD_JSON}, "start": "${START}", "end": "${END}", "exit_code": ${RC}, "pre_sec": ${PRE_SEC}, "post_sec": ${POST_SEC}, "observer_alive_at_end": ${OBS_ALIVE}}
JSON
echo "[capture] ${LABEL}: ${START} -> ${END} rc=${RC} flows=$(wc -l < "${RAW_DIR}/${LABEL}.jsonl") observer_alive=${OBS_ALIVE}"
if [[ ${OBS_ALIVE} -eq 0 ]]; then
  echo "[capture] ${LABEL}: observer stopped early, capture is truncated" >&2
  exit 3
fi
