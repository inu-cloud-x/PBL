#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export KUBECONFIG="$ROOT/.runtime/kubeconfig"
[[ "$(kubectl config current-context)" == kind-kubechainguard ]] || { echo 'Wrong context' >&2; exit 1; }
kubectl apply -f "$ROOT/infra/k8s/anvil.yaml"
kubectl -n chain rollout status deployment/anvil --timeout=120s
if [[ -n "$(kubectl -n chain logs deployment/anvil --tail=30)" ]]; then
  echo 'Anvil produced startup output; inspect privately before continuing' >&2
  exit 1
fi
"$ROOT/scripts/forge.sh" build --quiet
"$ROOT/scripts/forge.sh" test --quiet
"$ROOT/scripts/with-rpc.sh" "$ROOT/.venv/bin/python" "$ROOT/scripts/chain.py" deploy
