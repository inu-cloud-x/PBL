#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export KUBECONFIG="$ROOT/.runtime/kubeconfig"
[[ "$(kubectl config current-context)" == kind-kubechainguard ]] || { echo 'Wrong context' >&2; exit 1; }
RECIPIENT="$("$ROOT/.venv/bin/python" -c 'import json,sys; print(json.load(open(sys.argv[1]))["beneficiary"])' "$ROOT/.runtime/chain-state.json")"
STATUS="$(kubectl -n web exec deployment/dapp -- python -c '
import json, sys, urllib.error, urllib.request
data = json.dumps({"request_id": "web-boundary-probe", "recipient": sys.argv[1], "amount_test": 1}).encode()
req = urllib.request.Request("http://wallet.wallet.svc.cluster.local:8080/withdraw", data=data,
                             headers={"Content-Type": "application/json"}, method="POST")
try:
    urllib.request.urlopen(req, timeout=8)
    print("unexpected-success")
except urllib.error.HTTPError as exc:
    print(exc.code)
' "$RECIPIENT")"
[[ "$STATUS" == 401 ]] || { echo "web-to-wallet boundary failed: $STATUS" >&2; exit 1; }
echo 'web Pod without administrator token: HTTP 401 PASS'
