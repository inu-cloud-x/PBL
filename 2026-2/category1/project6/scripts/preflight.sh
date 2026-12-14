#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
printf 'project=%s\n' "$ROOT"
for tool in git gh docker kind kubectl python3 helm anvil forge; do
  if command -v "$tool" >/dev/null 2>&1; then printf '%s=present\n' "$tool"; else printf '%s=missing\n' "$tool"; fi
done
docker info --format 'docker_server={{.ServerVersion}}' >/dev/null
kind get clusters
if [[ -f "$ROOT/.runtime/kubeconfig" ]]; then
  KUBECONFIG="$ROOT/.runtime/kubeconfig" kubectl config current-context
fi
