#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/env.sh"
python3 scripts/deploy_client.py exec generate > results/artifact-generation.log 2>&1
python3 scripts/deploy_client.py exec profile > results/artifact-profile.log 2>&1
if [ ! -f results/private/signing.pk8 ]; then
 java -cp 'client/target/classes:client/target/dependency/*' lab.channelguard.Main keys results/private
fi
python3 scripts/sign_artifacts.py
python3 scripts/deploy_client.py policy channelguard-fabric
python3 scripts/deploy_client.py prepare channelguard-client
