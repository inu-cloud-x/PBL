#!/usr/bin/env python3
"""Check known local test secrets against lab logs without printing any content."""

import base64
import os
import subprocess
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
KUBECONFIG = str(ROOT / ".runtime/kubeconfig")
env = {**os.environ, "KUBECONFIG": KUBECONFIG}
values = []
for name in ("deployer.key", "treasury.key", "attacker.key", "admin.token"):
    value = (ROOT / ".runtime" / name).read_text().strip()
    values += [value, value.removeprefix("0x"), base64.b64encode(value.encode()).decode()]
sources = {
    "audit": subprocess.check_output(["docker", "exec", "kubechainguard-control-plane", "cat",
                                      "/var/log/kubernetes/kcg-audit/audit.log"], text=True),
}
for namespace, deployment in (("chain", "anvil"), ("web", "dapp"), ("wallet", "wallet")):
    sources[f"{namespace}/{deployment}"] = subprocess.check_output(
        ["kubectl", "-n", namespace, "logs", f"deployment/{deployment}", "--tail=1000"],
        text=True, env=env)
for label, content in sources.items():
    if any(value and value in content for value in values):
        raise SystemExit(f"Known test secret found in {label} log")
print("known test secret exposure in audit and workload logs: PASS")
