#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export KUBECONFIG="$ROOT/.runtime/kubeconfig"
export KCG_RPC_URL=http://127.0.0.1:18545
[[ "$(kubectl config current-context)" == kind-kubechainguard ]] || { echo 'Wrong context' >&2; exit 1; }
kubectl -n chain port-forward --address 127.0.0.1 svc/anvil 18545:8545 > "$ROOT/.runtime/rpc-port-forward.log" 2>&1 &
PF_PID=$!
trap 'kill "$PF_PID" 2>/dev/null || true; wait "$PF_PID" 2>/dev/null || true' EXIT
for _ in $(seq 1 40); do
  if curl --silent --fail --max-time 1 -H 'Content-Type: application/json' -d '{"jsonrpc":"2.0","method":"eth_chainId","params":[],"id":1}' "$KCG_RPC_URL" | rg -q '0x7a69'; then
    "$@"
    exit $?
  fi
  kill -0 "$PF_PID" 2>/dev/null || { echo 'RPC port-forward exited' >&2; exit 1; }
  sleep 0.5
done
echo 'RPC not ready' >&2
exit 1
