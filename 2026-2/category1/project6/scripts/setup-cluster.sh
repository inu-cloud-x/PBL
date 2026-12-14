#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
NAME=kubechainguard
if kind get clusters | grep -Fxq "$NAME"; then
  echo "Cluster $NAME already exists; refusing to recreate it."
  exit 1
fi
mkdir -p "$ROOT/.runtime/audit-logs"
chmod 700 "$ROOT/.runtime" "$ROOT/.runtime/audit-logs"
sed "s|__PROJECT_ROOT__|$ROOT|g" "$ROOT/infra/kind/cluster.yaml" > "$ROOT/.runtime/kind-config.yaml"
kind create cluster --name "$NAME" --config "$ROOT/.runtime/kind-config.yaml" --kubeconfig "$ROOT/.runtime/kubeconfig" --image kindest/node:v1.32.2@sha256:f226345927d7e348497136874b6d207e0b32cc52154ad8323129352923a3142f
chmod 600 "$ROOT/.runtime/kubeconfig"
KUBECONFIG="$ROOT/.runtime/kubeconfig" kubectl apply -f "$ROOT/infra/k8s/namespaces.yaml"
KUBECONFIG="$ROOT/.runtime/kubeconfig" kubectl get nodes
