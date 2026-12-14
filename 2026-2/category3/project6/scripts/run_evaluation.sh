#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/env.sh"
# Full B4/B5 comparison requires a fresh project deployment, before webhook registration.
if kubectl --context "$CG_CONTEXT" get mutatingwebhookconfiguration channelguard-mutate >/dev/null 2>&1; then
 echo 'Full manual comparison requires the pre-admission stage. Existing protected deployment preserved.' >&2
 echo 'Use python3 scripts/evaluate.py full for live protected regression.' >&2
 exit 2
fi
bash scripts/run_baseline.sh
python3 scripts/evaluate.py manual
python3 scripts/evaluate.py performance B0 B2 B3 B4
python3 scripts/deploy_controller.py install
python3 scripts/deploy_controller.py register
python3 scripts/deploy_client.py protected
python3 scripts/evaluate.py full
python3 scripts/evaluate.py performance B5
.venv/bin/python scripts/generate_figures.py
