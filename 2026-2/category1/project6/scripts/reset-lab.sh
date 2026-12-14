#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export KUBECONFIG="$ROOT/.runtime/kubeconfig"
[[ "$(kubectl config current-context)" == kind-kubechainguard ]] || { echo 'Wrong context' >&2; exit 1; }
[[ "$(kubectl -n chain get deployment anvil -o jsonpath='{.metadata.labels.app\.kubernetes\.io/part-of}')" == kubechainguard ]] || { echo 'Anvil is not project-owned' >&2; exit 1; }
kubectl -n web scale deployment/dapp --replicas=0
kubectl -n wallet scale deployment/wallet --replicas=0
kubectl -n web wait --for=delete pod -l app=dapp --timeout=90s
kubectl -n wallet wait --for=delete pod -l app=wallet --timeout=90s
kubectl -n wallet delete persistentvolumeclaim wallet-approval-db --wait=true
kubectl -n wallet delete rolebinding web-secret-reader --ignore-not-found >/dev/null
kubectl -n wallet delete role web-secret-reader --ignore-not-found >/dev/null
kubectl -n chain rollout restart deployment/anvil
kubectl -n chain rollout status deployment/anvil --timeout=120s
"$ROOT/scripts/chain-deploy.sh"
"$ROOT/scripts/app-deploy.sh"
echo 'Only KubeChainGuard chain and approval data reset; local keys preserved.'
