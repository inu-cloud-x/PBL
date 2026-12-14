#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/env.sh"
python3 scripts/e1_baselines.py
python3 scripts/deploy_client.py exec smoke B0
python3 scripts/deploy_client.py exec e2
cp .state/work/e2.json evaluation/raw/e2.json
