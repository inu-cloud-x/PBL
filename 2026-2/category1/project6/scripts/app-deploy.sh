#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export KUBECONFIG="$ROOT/.runtime/kubeconfig"
[[ "$(kubectl config current-context)" == kind-kubechainguard ]] || { echo 'Wrong context' >&2; exit 1; }
[[ -s "$ROOT/.runtime/chain-state.json" && -s "$ROOT/.runtime/treasury.key" && -s "$ROOT/.runtime/admin.token" ]] || { echo 'Chain state or local secret missing' >&2; exit 1; }
docker build -q -t kubechainguard/services:cp2 -f "$ROOT/services/Dockerfile" "$ROOT" > "$ROOT/.runtime/app-image-id"
kind load docker-image kubechainguard/services:cp2 --name kubechainguard
kubectl -n wallet create secret generic treasury-key --from-file=private_key="$ROOT/.runtime/treasury.key" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl -n wallet create secret generic wallet-admin --from-file=token="$ROOT/.runtime/admin.token" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
"$ROOT/.venv/bin/python" - "$ROOT/.runtime/chain-state.json" <<'PY' | kubectl apply -f - >/dev/null
import json, sys
s = json.load(open(sys.argv[1]))
print('apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: chain-config\n  namespace: web\ndata:')
print(f'  token_contract: "{s["token_contract"]}"')
print('---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: chain-config\n  namespace: wallet\ndata:')
print(f'  token_contract: "{s["token_contract"]}"\n  treasury_address: "{s["treasury"]}"')
PY
kubectl apply -f "$ROOT/infra/k8s/apps.yaml"
kubectl -n web scale deployment/dapp --replicas=1
kubectl -n wallet scale deployment/wallet --replicas=1
kubectl -n web rollout restart deployment/dapp
kubectl -n wallet rollout restart deployment/wallet
kubectl -n web rollout status deployment/dapp --timeout=150s
kubectl -n wallet rollout status deployment/wallet --timeout=150s
