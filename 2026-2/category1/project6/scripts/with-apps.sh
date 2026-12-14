#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export KUBECONFIG="$ROOT/.runtime/kubeconfig"
export KCG_RPC_URL=http://127.0.0.1:18545
export KCG_WEB_URL=http://127.0.0.1:18080
export KCG_WALLET_URL=http://127.0.0.1:18081
[[ "$(kubectl config current-context)" == kind-kubechainguard ]] || { echo 'Wrong context' >&2; exit 1; }
kubectl -n chain port-forward --address 127.0.0.1 svc/anvil 18545:8545 > "$ROOT/.runtime/rpc-port-forward.log" 2>&1 & RPC_PID=$!
kubectl -n web port-forward --address 127.0.0.1 svc/dapp 18080:8080 > "$ROOT/.runtime/web-port-forward.log" 2>&1 & WEB_PID=$!
kubectl -n wallet port-forward --address 127.0.0.1 svc/wallet 18081:8080 > "$ROOT/.runtime/wallet-port-forward.log" 2>&1 & WALLET_PID=$!
trap 'kill "$RPC_PID" "$WEB_PID" "$WALLET_PID" 2>/dev/null || true; wait "$RPC_PID" "$WEB_PID" "$WALLET_PID" 2>/dev/null || true' EXIT
for _ in $(seq 1 40); do
  if curl --silent --fail --max-time 1 "$KCG_WEB_URL/health" >/dev/null && curl --silent --fail --max-time 1 "$KCG_WALLET_URL/health" >/dev/null; then
    "$@"
    exit $?
  fi
  for pid in "$RPC_PID" "$WEB_PID" "$WALLET_PID"; do kill -0 "$pid" 2>/dev/null || { echo 'Port-forward exited' >&2; exit 1; }; done
  sleep 0.5
done
echo 'Services not ready' >&2
exit 1
