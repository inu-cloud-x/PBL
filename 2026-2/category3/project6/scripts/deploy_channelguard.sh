#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/env.sh"
CGO_ENABLED=0 go build -C channelguard/security-controller -o "$ROOT/.state/controller-server" .
python3 scripts/deploy_controller.py install
python3 scripts/deploy_controller.py register
python3 scripts/deploy_client.py protected
