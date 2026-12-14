#!/usr/bin/env python3
"""Real Kubernetes normal-withdrawal integration check; writes only public evidence."""

import json
import os
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path

from web3 import Web3


ROOT = Path(__file__).resolve().parents[1]
STATE = json.loads((ROOT / ".runtime/chain-state.json").read_text())
WEB = os.environ.get("KCG_WEB_URL", "http://127.0.0.1:18080")
WALLET = os.environ.get("KCG_WALLET_URL", "http://127.0.0.1:18081")
w3 = Web3(Web3.HTTPProvider(os.environ.get("KCG_RPC_URL", "http://127.0.0.1:18545")))
from services_abi import TOKEN_ABI  # noqa: E402


def call(base: str, path: str, data: dict | None = None, auth: bool = False) -> tuple[int, dict]:
    payload = None if data is None else json.dumps(data).encode()
    headers = {"Content-Type": "application/json"}
    if auth:
        headers["Authorization"] = "Bearer " + (ROOT / ".runtime/admin.token").read_text().strip()
    request = urllib.request.Request(base + path, data=payload, headers=headers,
                                     method="POST" if data is not None else "GET")
    try:
        with urllib.request.urlopen(request, timeout=40) as response:
            return response.status, json.load(response)
    except urllib.error.HTTPError as exc:
        return exc.code, json.load(exc)


def main() -> None:
    assert w3.eth.chain_id == 31337
    token = w3.eth.contract(address=STATE["token_contract"], abi=TOKEN_ABI)
    treasury_before = token.functions.balanceOf(STATE["treasury"]).call()
    recipient_before = token.functions.balanceOf(STATE["beneficiary"]).call()
    attacker_before = token.functions.balanceOf(STATE["attacker"]).call()
    assert (treasury_before, recipient_before, attacker_before) == (1000 * 10**18, 0, 0)
    status, web_balance = call(WEB, f'/balance/{STATE["treasury"]}')
    assert status == 200 and web_balance["balance_test"] == 1000
    request = {"request_id": str(uuid.uuid4()), "recipient": STATE["beneficiary"], "amount_test": 10}
    unauthorized, _ = call(WALLET, "/withdraw", request)
    assert unauthorized == 401
    status, approval = call(WALLET, "/withdraw", request, auth=True)
    assert status == 200 and approval["approval_status"] == "confirmed"
    assert approval["authorized_principal"] == "lab-admin"
    assert approval["amount"] == str(10 * 10**18)
    duplicate_status, duplicate = call(WALLET, "/withdraw", request, auth=True)
    assert duplicate_status == 200 and duplicate["transaction_hash"] == approval["transaction_hash"]
    record_status, record = call(WALLET, f'/approvals/{request["request_id"]}', auth=True)
    assert record_status == 200 and record["transaction_hash"] == approval["transaction_hash"]
    receipt = w3.eth.get_transaction_receipt(approval["transaction_hash"])
    transfers = token.events.Transfer().process_receipt(receipt)
    assert receipt.status == 1 and len(transfers) == 1
    assert transfers[0]["args"]["from"] == STATE["treasury"]
    assert transfers[0]["args"]["to"] == STATE["beneficiary"]
    assert transfers[0]["args"]["value"] == 10 * 10**18
    treasury_after = token.functions.balanceOf(STATE["treasury"]).call()
    recipient_after = token.functions.balanceOf(STATE["beneficiary"]).call()
    attacker_after = token.functions.balanceOf(STATE["attacker"]).call()
    assert (treasury_after, recipient_after, attacker_after) == (990 * 10**18, 10 * 10**18, 0)
    tx_status, dapp_tx = call(WEB, f'/transactions/{approval["transaction_hash"]}')
    assert tx_status == 200 and dapp_tx["status"] == 1 and len(dapp_tx["transfers"]) == 1
    result = {"scenario": "N2", "verified_at": datetime.now(timezone.utc).isoformat(),
              "chain_id": 31337, "chain_run_id": STATE["genesis_hash"],
              "contract": STATE["token_contract"], "treasury": STATE["treasury"],
              "beneficiary": STATE["beneficiary"], "attacker": STATE["attacker"],
              "request_id": request["request_id"], "transaction_hash": approval["transaction_hash"],
              "receipt_status": receipt.status, "transfer_amount_test": 10,
              "treasury_before_test": 1000, "treasury_after_test": 990,
              "beneficiary_before_test": 0, "beneficiary_after_test": 10,
              "attacker_test": 0, "unauthorized_http_status": unauthorized,
              "approval_status": approval["approval_status"], "duplicate_hash_same": True}
    target = ROOT / "results/cp1-normal.json"
    target.parent.mkdir(exist_ok=True)
    target.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
