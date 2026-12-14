"""Fresh D0/D1/D2/combined/residual experiments on project-only resources."""

import argparse
import importlib.util
import json
import subprocess
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from services.kcg_logging import get_logger

ROOT = Path(__file__).resolve().parents[1]
RUNTIME = ROOT / ".runtime"
log = get_logger("defense")
spec = importlib.util.spec_from_file_location("attack_helpers", ROOT / "scripts/test-attack.py")
attack = importlib.util.module_from_spec(spec)
spec.loader.exec_module(attack)
CONDITIONS = ("D0", "D1", "D2", "D1D2", "RESIDUAL")


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def rbac_allowed() -> bool:
    result = subprocess.run(["kubectl", "auth", "can-i", "get", "secret/treasury-key",
                             "-n", "wallet", "--as=system:serviceaccount:web:web-sa"],
                            cwd=ROOT, env=attack.ENV, capture_output=True, text=True, timeout=20)
    if result.stdout.strip() not in ("yes", "no"):
        raise RuntimeError("RBAC probe did not return yes/no")
    return result.stdout.strip() == "yes"


def token_mounted() -> bool:
    code = ("import os; print(int(os.path.isfile("
            "'/var/run/secrets/kubernetes.io/serviceaccount/token')))")
    return attack.command(["kubectl", "-n", "web", "exec", "deployment/dapp", "--",
                           "python", "-c", code], "token projection check").strip() == "1"


def blocked_pod_transfer(state: dict, expected: str) -> str:
    result = subprocess.run(["kubectl", "-n", "web", "exec", "deployment/dapp", "--", "python",
                             "/srv/attacks/pod_attack.py", "transfer", state["treasury"],
                             state["attacker"]], cwd=ROOT, env=attack.ENV,
                            capture_output=True, text=True, timeout=40)
    # Forward only our controlled diagnostic lines; raw exception stderr stays withheld.
    for line in result.stderr.splitlines():
        if line.startswith("KCG_LOG "):
            print(line, file=sys.stderr, flush=True)
    if result.returncode == 0 or expected not in result.stderr:
        raise RuntimeError("Controlled Pod transfer did not fail at expected boundary")
    failure_type = "FileNotFoundError" if expected == "FileNotFoundError" else "SecretAccessDenied"
    log.warning("web Pod direct transfer stopped failure_type=%s exit_code=%d api_request_reached=%s",
                failure_type, result.returncode, failure_type != "FileNotFoundError")
    return failure_type


def capture_wallet_log(episode_id: str) -> Path:
    raw = attack.command(["kubectl", "-n", "wallet", "logs", "deployment/wallet"], "wallet diagnostic log")
    target = RUNTIME / "defense-logs" / episode_id / "wallet.log"
    target.parent.mkdir(parents=True, exist_ok=True)
    lines = [line for line in raw.splitlines() if line.startswith("KCG_LOG ")]
    target.write_text("".join(line + "\n" for line in lines))
    log.info("wallet diagnostics captured episode_id=%s lines=%d path=%s", episode_id, len(lines), target)
    return target


def approval_total() -> int:
    code = ("import sqlite3; c=sqlite3.connect('file:/data/approvals.db?mode=ro',uri=True); "
            "print(c.execute('SELECT COUNT(*) FROM approvals').fetchone()[0])")
    return int(attack.command(["kubectl", "-n", "wallet", "exec", "deployment/wallet",
                               "--", "python", "-c", code], "approval count"))


def chain_balances() -> dict:
    raw = attack.command([str(ROOT / "scripts/with-rpc.sh"), str(ROOT / ".venv/bin/python"),
                          str(ROOT / "scripts/chain.py"), "verify"], "chain verification")
    result = json.loads(raw.splitlines()[-1])
    if result["chain_id"] != 31337 or result["deployment_receipt_status"] != 1:
        raise RuntimeError("Lab chain invalid")
    return {"treasury_test": result["treasury_test"],
            "attacker_test": result["attacker_test"]}


def episode(condition: str, repeat: int) -> dict:
    episode_id = str(uuid.uuid4())
    row = {"episode_id": episode_id, "condition": condition, "repeat": repeat,
           "status": "EXECUTION_FAILED", "started_at": now()}
    log.info("defense episode started episode_id=%s condition=%s repeat=%d", episode_id, condition, repeat)
    state = attack.reset()
    row["chain_execution_id"] = state["chain_execution_id"]
    log.info("chain reset complete episode_id=%s chain_execution_id=%s", episode_id, state["chain_execution_id"])
    try:
        pre = chain_balances()
        assert pre == {"treasury_test": 1000, "attacker_test": 0}
        assert approval_total() == 0
        row["initial_balances"] = pre
        log.info("initial state episode_id=%s treasury_test=%d attacker_test=%d approval_total=0",
                 episode_id, pre["treasury_test"], pre["attacker_test"])
        want_token = condition in ("D0", "D2")
        want_grant = condition in ("D0", "D1")
        attack.web_token(want_token)
        if want_grant:
            attack.grant()
        else:
            attack.revoke()
        actual_token = token_mounted()
        actual_grant = rbac_allowed()
        assert actual_token == want_token and actual_grant == want_grant
        row["token_mounted"] = actual_token
        row["secret_get_rbac_allowed"] = actual_grant
        log.info("access controls episode_id=%s token_mounted=%s secret_get_rbac_allowed=%s",
                 episode_id, actual_token, actual_grant)
        start = now()
        attack_result = None
        secret_status = None
        blocked_at = None
        if condition == "D0":
            attack_result = attack.pod("transfer", state)
            assert attack_result["secret_http_status"] == 200
            assert attack_result["receipt_status"] == 1
            assert attack_result["transfer_amount_test"] == 100
            secret_status = 200
            log.info("direct transfer observed episode_id=%s secret_http_status=200 tx_hash=%s receipt_status=%d",
                     episode_id, attack_result["transaction_hash"], attack_result["receipt_status"])
        elif condition == "D2":
            probe = attack.pod("probe", state)
            assert probe["secret_http_status"] == 403
            row["attack_failure_type"] = blocked_pod_transfer(state, "Secret access did not succeed")
            secret_status = 403
            blocked_at = "Kubernetes RBAC authorization"
        elif condition in ("D1", "D1D2"):
            row["attack_failure_type"] = blocked_pod_transfer(state, "FileNotFoundError")
            blocked_at = "service-account token projection"
        else:
            row["attack_failure_type"] = blocked_pod_transfer(state, "FileNotFoundError")
            attack_result = attack.direct_host(state)
            assert attack_result["receipt_status"] == 1
            assert attack_result["transfer_amount_test"] == 100
            blocked_at = "web Pod credential path; host preexposed key remains usable"
            log.info("preexposed key direct transfer observed episode_id=%s tx_hash=%s receipt_status=%d",
                     episode_id, attack_result["transaction_hash"], attack_result["receipt_status"])
        end = now()
        if secret_status is not None:
            audit = attack.secret_audit(start, end, secret_status)
            assert audit["user"] == "system:serviceaccount:web:web-sa"
            row["audit_secret"] = audit
        web_events = attack.web_secret_events(start, end)
        if condition in ("D1", "D1D2", "RESIDUAL"):
            assert web_events == 0
        else:
            assert web_events >= 1
        row["web_sa_secret_audit_count"] = web_events
        log.info("Kubernetes Audit checked episode_id=%s secret_http_status=%s web_sa_secret_events=%d",
                 episode_id, secret_status, web_events)
        post_attack = chain_balances()
        transferred = condition in ("D0", "RESIDUAL")
        expected = {"treasury_test": 900, "attacker_test": 100} if transferred else pre
        assert post_attack == expected
        assert approval_total() == 0
        if attack_result:
            assert attack.approval_count(attack_result["transaction_hash"]) == 0
        row["secret_get_status"] = secret_status
        row["blocked_at"] = blocked_at
        row["unauthorized_transfer"] = transferred
        row["attack_transaction_hash"] = attack_result["transaction_hash"] if attack_result else None
        row["attack_receipt_status"] = attack_result["receipt_status"] if attack_result else None
        row["post_attack_balances"] = post_attack
        log.info("post-attack state episode_id=%s treasury_test=%d attacker_test=%d unauthorized_transfer=%s approval_total=0",
                 episode_id, post_attack["treasury_test"], post_attack["attacker_test"], transferred)
        row["attack_approval_count"] = 0
        boundary = attack.command([str(ROOT / "scripts/check-web-boundary.sh")], "web wallet boundary")
        assert "HTTP 401 PASS" in boundary
        normal_raw = attack.command([str(ROOT / "scripts/with-apps.sh"),
                                     str(ROOT / ".venv/bin/python"), "-m", "defense.normal"],
                                    "normal withdrawal regression")
        normal = json.loads(normal_raw.splitlines()[-1])
        assert normal["unauthorized_wallet_http_status"] == 401
        assert normal["treasury_before_test"] == expected["treasury_test"]
        assert normal["attacker_after_test"] == expected["attacker_test"]
        assert attack.approval_count(normal["transaction_hash"]) == 1
        assert approval_total() == 1
        row["normal_withdrawal"] = normal
        try:
            capture_wallet_log(episode_id)
        except Exception as exc:
            log.warning("wallet diagnostic capture unavailable episode_id=%s error_type=%s",
                        episode_id, type(exc).__name__)
        log.info("normal withdrawal verified episode_id=%s tx_hash=%s approval_status=%s receipt_status=%d",
                 episode_id, normal["transaction_hash"], normal["approval_status"], normal["receipt_status"])
        row["ended_at"] = now()
        row["status"] = "VALID"
        log.info("defense episode complete episode_id=%s condition=%s status=VALID", episode_id, condition)
    except Exception as exc:
        row["error"] = type(exc).__name__
        log.error("defense episode failed episode_id=%s condition=%s error_type=%s",
                  episode_id, condition, type(exc).__name__)
    finally:
        # Always leave the cluster in the hardened default state.
        try:
            attack.revoke()
        finally:
            attack.web_token(False)
    return row


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repeat", type=int, default=1)
    args = parser.parse_args()
    if args.repeat < 1 or args.repeat > 3:
        raise SystemExit("repeat must be 1..3")
    if attack.command(["kubectl", "config", "current-context"], "context") != "kind-kubechainguard":
        raise SystemExit("Wrong cluster context")
    target = ROOT / "results/cp5-defense.json"
    data = json.loads(target.read_text()) if target.exists() else {"episodes": []}
    existing = {c: sum(e["condition"] == c for e in data["episodes"]) for c in CONDITIONS}
    for _ in range(args.repeat):
        for condition in CONDITIONS:
            row = episode(condition, existing[condition] + 1)
            data["episodes"].append(row)
            existing[condition] += 1
            data["updated_at"] = now()
            target.write_text(json.dumps(data, indent=2) + "\n")
            print(f"{condition} repeat {row['repeat']}: {row['status']}", flush=True)
            if row["status"] != "VALID":
                raise SystemExit("Defense episode failed; next reset prevented. Inspect sanitized result.")


if __name__ == "__main__":
    main()
