#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
IMAGE=ghcr.io/foundry-rs/foundry@sha256:043752653d5be351c71709091b3db97c4421c907eb40ea294195e7f532aadf46
docker run --rm --user "$(id -u):$(id -g)" --env HOME=/tmp --volume "$ROOT/blockchain:/work" --workdir /work --entrypoint forge "$IMAGE" "$@"
