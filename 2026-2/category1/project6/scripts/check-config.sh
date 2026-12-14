#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
python3 - "$ROOT" <<'PY'
import pathlib
import sys
root = pathlib.Path(sys.argv[1])
policy = (root / "infra/audit/audit-policy.yaml").read_text()
assert "RequestResponse" not in policy and "level: Metadata" in policy
assert "secrets" in policy and "pods/exec" in policy
config = (root / "infra/kind/cluster.yaml").read_text()
assert "apiServerAddress: 127.0.0.1" in config
assert "audit-policy-file:" in config
print("config static checks: PASS")
PY
