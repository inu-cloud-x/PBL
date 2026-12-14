#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export KUBECONFIG="$ROOT/.runtime/kubeconfig"
LOG="$ROOT/.runtime/audit-logs/audit.log"
[[ -f "$KUBECONFIG" && -f "$LOG" ]] || { echo 'Dedicated cluster artifacts missing' >&2; exit 1; }
[[ "$(kubectl config current-context)" == 'kind-kubechainguard' ]] || { echo 'Wrong Kubernetes context' >&2; exit 1; }
docker info >/dev/null
kubectl get nodes -o name
NS="kcg-smoke-$(date +%s)-$$"
cleanup() { kubectl delete namespace "$NS" --ignore-not-found --wait=false >/dev/null 2>&1 || true; }
trap cleanup EXIT
kubectl create namespace "$NS" >/dev/null
kubectl -n "$NS" create secret generic audit-smoke --from-literal=probe=kcg-audit-body-sentinel >/dev/null
kubectl -n "$NS" get secret audit-smoke -o name >/dev/null
kubectl -n "$NS" create configmap audit-smoke --from-literal=probe=ok >/dev/null
kubectl -n "$NS" get configmap audit-smoke -o name >/dev/null
python3 - "$NS" <<'PY'
import json
import subprocess
import sys
import time
ns = sys.argv[1]
for _ in range(30):
    data = subprocess.check_output(['docker', 'exec', 'kubechainguard-control-plane',
                                    'cat', '/var/log/kubernetes/kcg-audit/audit.log'], text=True)
    events = [json.loads(line) for line in data.splitlines() if line]
    matched = [e for e in events if e.get('objectRef', {}).get('namespace') == ns
               and e.get('objectRef', {}).get('name') == 'audit-smoke'
               and e.get('verb') == 'get' and e.get('stage') == 'ResponseComplete']
    secret = [e for e in matched if e.get('objectRef', {}).get('resource') == 'secrets']
    config = [e for e in matched if e.get('objectRef', {}).get('resource') == 'configmaps']
    if secret and config:
        assert 'kcg-audit-body-sentinel' not in data
        assert all(e.get('level') == 'Metadata' and 'requestObject' not in e and 'responseObject' not in e for e in events)
        assert all(e.get('user', {}).get('username') and e.get('responseStatus', {}).get('code') == 200 for e in matched)
        print('audit metadata and body exclusion: PASS')
        print('sample: user=<present> verb=get resources=secrets,configmaps status=200 stage=ResponseComplete')
        break
    time.sleep(1)
else:
    raise SystemExit('Expected audit events not observed')
PY
kubectl delete namespace "$NS" --wait=true --timeout=60s >/dev/null
trap - EXIT
echo 'namespace create/delete and Kubernetes API: PASS'
