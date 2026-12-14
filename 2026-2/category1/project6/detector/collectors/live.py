"""Collect normalized public metadata from one live lab episode."""

import json
import os
import subprocess
import uuid
from datetime import datetime, timezone
from pathlib import Path

from web3 import Web3
from services.kcg_logging import get_logger, safe

ROOT = Path(__file__).resolve().parents[2]
log = get_logger("collector")


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def command(argv: list[str]) -> str:
    env = {**os.environ, "KUBECONFIG": str(ROOT / ".runtime/kubeconfig")}
    result = subprocess.run(argv, cwd=ROOT, env=env, capture_output=True, text=True, timeout=120)
    if result.returncode:
        raise RuntimeError(f"Evidence collector command failed: {argv[0]} (output withheld)")
    return result.stdout


def envelope(kind: str, state: dict, episode_id: str, event_time: str) -> dict:
    return {"schema_version": 1, "event_id": str(uuid.uuid4()), "source": kind,
            "collection_status": "complete", "kind": kind, "episode_id": episode_id,
            "chain_execution_id": state["chain_execution_id"],
            "chain_id": state["chain_id"], "event_time": event_time,
            "observed_at": now(), "ingested_at": now()}


def audit(state: dict, episode_id: str, start: str, end: str) -> list[dict]:
    log.info("Kubernetes Audit collection started episode_id=%s start=%s end=%s", episode_id, start, end)
    raw = command(["docker", "exec", "kubechainguard-control-plane", "cat",
                   "/var/log/kubernetes/kcg-audit/audit.log"])
    low = datetime.fromisoformat(start)
    high = datetime.fromisoformat(end)
    items = []
    seen = set()
    for line in raw.splitlines():
        original = json.loads(line)
        if original.get("stage") != "ResponseComplete":
            continue
        stamp = original.get("stageTimestamp") or original.get("requestReceivedTimestamp")
        if not stamp or not low <= datetime.fromisoformat(stamp.replace("Z", "+00:00")) <= high:
            continue
        if original.get("level") != "Metadata" or "requestObject" in original or "responseObject" in original:
            raise RuntimeError("Audit policy exposed a request or response body")
        key = (original.get("auditID"), original.get("stage"))
        if key in seen:
            continue
        seen.add(key)
        ref = original.get("objectRef") or {}
        item = envelope("audit", state, episode_id, stamp)
        item.update({"audit_id": original.get("auditID"), "stage": original["stage"],
                     "treasury_address": state["treasury"],
                     "request_received_at": original.get("requestReceivedTimestamp"),
                     "stage_at": original.get("stageTimestamp"),
                     "user": (original.get("user") or {}).get("username"),
                     "verb": original.get("verb"), "namespace": ref.get("namespace"),
                     "resource": ref.get("resource"), "name": ref.get("name"),
                     "subresource": ref.get("subresource"),
                     "http_status": (original.get("responseStatus") or {}).get("code")})
        items.append(item)
        if (item["namespace"] == "wallet" and item["resource"] == "secrets" and
                item["name"] == "treasury-key"):
            log.info("Kubernetes Audit Secret event episode_id=%s audit_id=%s verb=%s http_status=%s user=%s",
                     episode_id, item["audit_id"], item["verb"], item["http_status"], safe(item["user"] or ""))
    log.info("Kubernetes Audit collection complete episode_id=%s events=%d", episode_id, len(items))
    return items


def approvals(state: dict, episode_id: str) -> list[dict]:
    log.info("Wallet approval collection started episode_id=%s", episode_id)
    code = ("import sqlite3,json; c=sqlite3.connect('file:/data/approvals.db?mode=ro',uri=True); "
            "c.row_factory=sqlite3.Row; print(json.dumps([dict(r) for r in "
            "c.execute('SELECT * FROM approvals')]))")
    raw = command(["kubectl", "-n", "wallet", "exec", "deployment/wallet", "--",
                   "python", "-c", code])
    rows = json.loads(raw)
    items = []
    for row in rows:
        item = envelope("approval", state, episode_id, row["timestamp"])
        item.update({key: row[key] for key in ("approval_id", "request_id", "chain_id", "token_contract",
                     "transaction_hash", "treasury_address", "recipient", "amount",
                     "approval_status", "authorized_principal")})
        items.append(item)
        log.info("Wallet approval observed episode_id=%s request_id=%s tx_hash=%s status=%s",
                 episode_id, safe(item["request_id"]), item["transaction_hash"], item["approval_status"])
    log.info("Wallet approval collection complete episode_id=%s rows=%d", episode_id, len(items))
    return items


def transfers(state: dict, episode_id: str) -> list[dict]:
    log.info("Anvil Transfer collection started episode_id=%s chain_execution_id=%s", episode_id, state["chain_execution_id"])
    from scripts.services_abi import TOKEN_ABI
    w3 = Web3(Web3.HTTPProvider(os.environ.get("KCG_RPC_URL", "http://127.0.0.1:18545"),
                               request_kwargs={"timeout": 20}))
    if not w3.is_connected() or w3.eth.chain_id != state["chain_id"]:
        raise RuntimeError("Chain connection or ID mismatch")
    if w3.eth.get_block(0)["hash"].hex() != state["genesis_hash"]:
        raise RuntimeError("Chain reset during collection")
    token = w3.eth.contract(address=state["token_contract"], abi=TOKEN_ABI)
    items = []
    for chain_log in token.events.Transfer().get_logs(from_block=1, to_block="latest"):
        tx_hash = w3.to_hex(chain_log["transactionHash"])
        receipt = w3.eth.get_transaction_receipt(tx_hash)
        if receipt.status != 1 or chain_log["args"]["from"].lower() != state["treasury"].lower():
            continue
        block = w3.eth.get_block(chain_log["blockNumber"])
        item = envelope("transfer", state, episode_id,
                        datetime.fromtimestamp(block["timestamp"], timezone.utc).isoformat())
        item.update({"transaction_hash": tx_hash, "token_contract": state["token_contract"],
                     "treasury_address": state["treasury"],
                     "from_address": chain_log["args"]["from"], "recipient": chain_log["args"]["to"],
                     "to_address": chain_log["args"]["to"],
                     "amount": str(chain_log["args"]["value"]),
                     "amount_base_units": str(chain_log["args"]["value"]), "transaction_status": receipt.status,
                     "block_number": chain_log["blockNumber"], "block_hash": w3.to_hex(chain_log["blockHash"]),
                     "log_index": chain_log["logIndex"]})
        items.append(item)
        log.info("Anvil Transfer observed episode_id=%s tx_hash=%s receipt_status=%d block=%d amount_base_units=%s",
                 episode_id, tx_hash, receipt.status, chain_log["blockNumber"], item["amount"])
    log.info("Anvil Transfer collection complete episode_id=%s events=%d", episode_id, len(items))
    return items
