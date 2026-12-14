#!/usr/bin/env python3
"""Conservative staged/tracked content check; reports file names, never matches."""

import re
import subprocess
import sys


MODE = "--tracked" if "--tracked" in sys.argv[1:] else "--staged"
source = ["git", "ls-files", "-z"] if MODE == "--tracked" else ["git", "diff", "--cached", "--name-only", "-z"]
paths = subprocess.check_output(source).decode().split("\0")
patterns = {
    "PEM private key": re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    "JWT": re.compile(rb"\beyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\b"),
    "Ethereum key literal": re.compile(rb"\b0x[a-fA-F0-9]{64}\b"),
    "credential assignment": re.compile(rb"(?im)^\s*(?:PRIVATE_KEY|SECRET_KEY|API_TOKEN|KUBE_TOKEN|PASSWORD)\s*[:=]\s*[^\s#]{8,}"),
}
blocked_names = (".env", ".pem", ".key", ".p12", ".pfx", "kubeconfig")
bad = []
for path in filter(None, paths):
    if path == ".env.example":
        continue
    if path.endswith(blocked_names) or "/.env" in path or path.startswith(".env"):
        bad.append((path, "blocked filename"))
        continue
    if MODE == "--tracked":
        data = open(path, "rb").read()
    else:
        result = subprocess.run(["git", "show", f":{path}"], capture_output=True)
        if result.returncode:
            continue  # deleted path
        data = result.stdout
    for name, pattern in patterns.items():
        if name == "Ethereum key literal":
            # Public transaction hashes have the same shape as private keys.
            unsafe_lines = [line for line in data.splitlines() if pattern.search(line)
                            and not any(field in line.lower() for field in
                                        (b'transaction_hash', b'deployment_tx', b'tx_hash'))]
            if unsafe_lines:
                bad.append((path, name))
        elif pattern.search(data):
            bad.append((path, name))
for path, reason in bad:
    print(f"BLOCKED {path}: {reason}", file=sys.stderr)
print(f"secret scan: {'FAIL' if bad else 'PASS'} ({MODE}, {len(list(filter(None, paths)))} files)")
sys.exit(bool(bad))
