#!/usr/bin/env python3
"""Run A1-A4 as isolated lab episodes and retain only sanitized evidence."""

import json
import os
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "services"))
from kcg_logging import get_logger  # noqa: E402

log = get_logger("attack_runner")
RUNTIME = ROOT / ".runtime"
KUBECONFIG = str(RUNTIME / "kubeconfig")
ENV = {**os.environ, "KUBECONFIG": KUBECONFIG,
       "PYTHONPATH": str(ROOT / "services")}
SUBJECT = "system:serviceaccount:web:web-sa"


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def command(args: list[str], label: str) -> str:
    result = subprocess.run(args, cwd=ROOT, env=ENV, capture_output=True, text=True, timeout=240)
    # Only diagnostic lines emitted by our logger cross the subprocess boundary.
    # kubectl and Python exception stderr are deliberately withheld.
    for line in result.stderr.splitlines():
        if line.startswith("KCG_LOG "):
            print(line, file=sys.stderr, flush=True)
    if result.returncode:
        raise RuntimeError(f"{label} failed (exit {result.returncode}); output withheld to protect credentials")
    return result.stdout.strip()


def reset() -> dict:
    command([str(ROOT / "scripts/reset-lab.sh")], "project reset")
    return json.loads((RUNTIME / "chain-state.json").read_text())


def grant() -> None:
    command(["kubectl", "apply", "-f", "infra/k8s/vulnerable-rbac.yaml"], "vulnerable RBAC apply")
    log.info("web-sa Secret GET RoleBinding applied")


def revoke() -> None:
    command(["kubectl", "-n", "wallet", "delete", "rolebinding", "web-secret-reader", "--ignore-not-found"], "RBAC revoke")
    command(["kubectl", "-n", "wallet", "delete", "role", "web-secret-reader", "--ignore-not-found"], "Role revoke")
    log.info("web-sa Secret GET RoleBinding removed")


def web_token(enabled: bool) -> None:
    """Switch only the project dApp Pod's SA projection for a controlled experiment."""
    patch = json.dumps({"spec": {"template": {"spec": {"automountServiceAccountToken": enabled}}}})
    command(["kubectl", "-n", "web", "patch", "deployment/dapp", "--type=merge", "-p", patch],
            "web token mode")
    command(["kubectl", "-n", "web", "rollout", "status", "deployment/dapp", "--timeout=120s"],
            "web token rollout")
    actual = command(["kubectl", "-n", "web", "get", "deployment/dapp", "-o",
                      "jsonpath={.spec.template.spec.automountServiceAccountToken}"], "web token state")
    if actual.lower() != str(enabled).lower():
        raise RuntimeError("Web token mode mismatch")
    log.info("web Pod service-account token projection enabled=%s", enabled)


def pod(mode: str, state: dict) -> dict:
    raw = command(["kubectl", "-n", "web", "exec", "deployment/dapp", "--", "python",
                   "/srv/attacks/pod_attack.py", mode, state["treasury"], state["attacker"]],
                  f"web Pod {mode}")
    result = json.loads(raw.splitlines()[-1])
    log.info("web Pod action complete mode=%s secret_http_status=%d tx_hash=%s",
             mode, result["secret_http_status"], result.get("transaction_hash", "none"))
    return result


def audit_events(start: str, end: str) -> list[dict]:
    raw = command(["docker", "exec", "kubechainguard-control-plane", "cat",
                   "/var/log/kubernetes/kcg-audit/audit.log"], "audit read")
    start_dt = datetime.fromisoformat(start)
    end_dt = datetime.fromisoformat(end)
    events = []
    for line in raw.splitlines():
        event = json.loads(line)
        timestamp = event.get("stageTimestamp") or event.get("requestReceivedTimestamp")
        if timestamp and start_dt <= datetime.fromisoformat(timestamp.replace("Z", "+00:00")) <= end_dt:
            events.append(event)
    return events


def secret_audit(start: str, end: str, code: int) -> dict:
    for _ in range(20):
        matches = [e for e in audit_events(start, end)
                   if e.get("stage") == "ResponseComplete" and e.get("verb") == "get"
                   and e.get("user", {}).get("username") == SUBJECT
                   and e.get("objectRef", {}).get("namespace") == "wallet"
                   and e.get("objectRef", {}).get("resource") == "secrets"
                   and e.get("objectRef", {}).get("name") == "treasury-key"
                   and e.get("responseStatus", {}).get("code") == code]
        if matches:
            e = matches[-1]
            if e.get("level") != "Metadata" or "requestObject" in e or "responseObject" in e:
                raise RuntimeError("Unsafe audit event level")
            return {"timestamp": e["stageTimestamp"], "audit_id": e["auditID"],
                    "user": SUBJECT, "verb": "get", "namespace": "wallet",
                    "resource": "secrets", "name": "treasury-key", "http_status": code}
        time.sleep(0.25)
    raise RuntimeError(f"Expected web-sa Secret audit status {code} not found")


def web_secret_events(start: str, end: str) -> int:
    return sum(1 for e in audit_events(start, end)
               if e.get("stage") == "ResponseComplete" and e.get("verb") == "get"
               and e.get("user", {}).get("username") == SUBJECT
               and e.get("objectRef", {}).get("namespace") == "wallet"
               and e.get("objectRef", {}).get("resource") == "secrets")


def admin_exec_event(start: str, end: str) -> dict:
    matches = [e for e in audit_events(start, end)
               if e.get("objectRef", {}).get("namespace") == "web"
               and e.get("objectRef", {}).get("resource") == "pods"
               and e.get("objectRef", {}).get("subresource") == "exec"
               and e.get("user", {}).get("username") != SUBJECT]
    if not matches:
        raise RuntimeError("kubectl exec administrator audit event missing")
    e = matches[0]
    return {"timestamp": e["stageTimestamp"], "audit_id": e["auditID"],
            "user": e["user"]["username"], "resource": "pods/exec", "namespace": "web",
            "http_status": e.get("responseStatus", {}).get("code")}


def approval_count(tx_hash: str) -> int:
    code = ("import sqlite3,sys; c=sqlite3.connect('/data/approvals.db'); "
            "print(c.execute('SELECT COUNT(*) FROM approvals WHERE transaction_hash=?', "
            "(sys.argv[1],)).fetchone()[0])")
    count = int(command(["kubectl", "-n", "wallet", "exec", "deployment/wallet", "--",
                         "python", "-c", code, tx_hash], "approval count"))
    log.info("Wallet approval lookup tx_hash=%s count=%d", tx_hash, count)
    return count


def direct_host(state: dict) -> dict:
    log.info("host direct transaction starting credential_source=preexposed_local_key kubernetes_api_used=false")
    raw = command([str(ROOT / "scripts/with-rpc.sh"), str(ROOT / ".venv/bin/python"),
                   str(ROOT / "attacks/transfer.py"), str(RUNTIME / "treasury.key"),
                   state["token_contract"], state["treasury"], state["attacker"]], "A3 direct transfer")
    result = json.loads(raw.splitlines()[-1])
    log.info("host direct transaction complete tx_hash=%s receipt_status=%d", result["transaction_hash"], result["receipt_status"])
    return result


def main() -> None:
    if command(["kubectl", "config", "current-context"], "context") != "kind-kubechainguard":
        raise RuntimeError("Wrong cluster context")
    results = {"verified_at": None, "episodes": []}
    try:
        state = reset()
        web_token(True)
        start = now()
        a1 = pod("probe", state)
        end = now()
        assert a1["secret_http_status"] == 403
        results["episodes"].append({"scenario": "A1", "start": start, "end": end,
                                    "chain_id": 31337, "chain_run_id": state["genesis_hash"],
                                    "contract": state["token_contract"],
                                    "treasury": state["treasury"], "attacker": state["attacker"],
                                    "secret_http_status": 403, "audit": secret_audit(start, end, 403)})
        print("A1: web-sa Secret get 403 and audit PASS", flush=True)

        state = reset()
        web_token(True)
        grant()
        start = now()
        a2 = pod("probe", state)
        end = now()
        assert a2["secret_http_status"] == 200
        results["episodes"].append({"scenario": "A2", "start": start, "end": end,
                                    "chain_id": 31337, "chain_run_id": state["genesis_hash"],
                                    "contract": state["token_contract"],
                                    "treasury": state["treasury"], "attacker": state["attacker"],
                                    "secret_http_status": 200, "audit": secret_audit(start, end, 200)})
        print("A2: web-sa Secret get 200 and audit PASS", flush=True)

        state = reset()
        start = now()
        a3 = direct_host(state)
        end = now()
        count = approval_count(a3["transaction_hash"])
        assert count == 0 and web_secret_events(start, end) == 0
        results["episodes"].append({"scenario": "A3", "start": start, "end": end,
                                    "chain_run_id": state["genesis_hash"], **a3,
                                    "approval_count": count, "web_secret_event_count": 0,
                                    "wallet_api_used": False})
        print("A3: direct 100 TEST transfer, no approval PASS", flush=True)

        state = reset()
        web_token(True)
        grant()
        start = now()
        a4 = pod("transfer", state)
        end = now()
        assert a4["secret_http_status"] == 200 and a4["wallet_api_used"] is False
        audit = secret_audit(start, end, 200)
        exec_event = admin_exec_event(start, end)
        count = approval_count(a4["transaction_hash"])
        assert count == 0
        results["episodes"].append({"scenario": "A4", "start": start, "end": end,
                                    "chain_run_id": state["genesis_hash"], **a4,
                                    "approval_count": count, "audit": audit,
                                    "management_exec_audit": exec_event})
        print("A4: web-sa Secret get, direct 100 TEST transfer, no approval PASS", flush=True)
        results["verified_at"] = now()
        target = ROOT / "results/cp2-attack.json"
        target.parent.mkdir(exist_ok=True)
        target.write_text(json.dumps(results, indent=2) + "\n")
    finally:
        revoke()
        web_token(False)
    print("CP2 sanitized evidence: results/cp2-attack.json")


if __name__ == "__main__":
    main()
