#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/env.sh"
# Explicit cleanup only. This script is never called by setup/evaluation.
# Retain PV data and all source/logs; no Docker/host directory cleanup occurs.
python3 - <<'PY'
from scripts.kube import k,OWNER
import json
for kind,name in [('mutatingwebhookconfiguration','channelguard-mutate'),('validatingwebhookconfiguration','channelguard-validate')]:
 try:x=json.loads(k('get',kind,name,'-o','json'))
 except RuntimeError:continue
 if x['metadata'].get('labels',{}).get('app.kubernetes.io/part-of')!=OWNER:raise RuntimeError('unowned '+name)
 k('delete',kind,name)
for ns in ['channelguard-client','channelguard-fabric','channelguard-system','channelguard-manual']:
 try:x=json.loads(k('get','ns',ns,'-o','json'))
 except RuntimeError:continue
 if x['metadata'].get('labels',{}).get('app.kubernetes.io/part-of')!=OWNER:raise RuntimeError('unowned namespace '+ns)
 k('delete','ns',ns,'--wait=false')
print('Only owned namespace/webhook objects requested for deletion. Retain PVs, data and logs are preserved.')
PY
