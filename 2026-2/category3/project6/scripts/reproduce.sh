#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
if kubectl --context kubernetes-admin@kubernetes get mutatingwebhookconfiguration channelguard-mutate >/dev/null 2>&1; then
 echo 'Protected installation exists. Use python3 scripts/regression.py, or explicitly clean the owned experiment first.' >&2
 exit 2
fi
python3 scripts/bootstrap_tools.py
source scripts/env.sh
bash scripts/preflight.sh
bash scripts/setup_environment.sh
mkdir -p .state
CGO_ENABLED=0 go build -C environment/fabric/chaincode -o "$ROOT/environment/fabric/generated/chaincode-server" .
CGO_ENABLED=0 go build -C channelguard/security-controller -o "$ROOT/.state/controller-server" .
bash scripts/deploy_fabric.sh
python3 scripts/deploy_chaincode.py
bash scripts/build_client.sh
python3 scripts/deploy_client.py runner
bash scripts/prepare_channel_artifacts.sh
python3 scripts/bootstrap_plotting.py
bash scripts/run_evaluation.sh
