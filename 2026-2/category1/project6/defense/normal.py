"""Verify normal approved withdrawal without changing CP1/CP4 result files."""

import json
import os
import urllib.error
import urllib.request
import uuid
from pathlib import Path

from web3 import Web3

from scripts.services_abi import TOKEN_ABI

ROOT = Path(__file__).resolve().parents[1]
WEI = 10**18


def request(base: str, path: str, data: dict | None = None, auth: bool = False) -> tuple[int, dict]:
    headers = {"Content-Type": "application/json"}
    if auth:
        headers["Authorization"] = "Bearer " + (ROOT / ".runtime/admin.token").read_text().strip()
    payload = None if data is None else json.dumps(data).encode()
    req = urllib.request.Request(base + path, data=payload, headers=headers,
                                 method="POST" if payload is not None else "GET")
    try:
        with urllib.request.urlopen(req, timeout=40) as response:
            return response.status, json.load(response)
    except urllib.error.HTTPError as exc:
        return exc.code, json.load(exc)


def main() -> None:
    state = json.loads((ROOT / ".runtime/chain-state.json").read_text())
    w3 = Web3(Web3.HTTPProvider(os.environ["KCG_RPC_URL"], request_kwargs={"timeout": 10}))
    if w3.eth.chain_id != 31337:
        raise RuntimeError("Wrong lab chain")
    token = w3.eth.contract(address=state["token_contract"], abi=TOKEN_ABI)
    treasury_before = token.functions.balanceOf(state["treasury"]).call()
    beneficiary_before = token.functions.balanceOf(state["beneficiary"]).call()
    attacker_before = token.functions.balanceOf(state["attacker"]).call()
    web_status, web = request(os.environ["KCG_WEB_URL"], f'/balance/{state["treasury"]}')
    assert web_status == 200 and web["balance_wei"] == str(treasury_before)
    data = {"request_id": str(uuid.uuid4()), "recipient": state["beneficiary"], "amount_test": 10}
    unauthorized, _ = request(os.environ["KCG_WALLET_URL"], "/withdraw", data)
    assert unauthorized == 401
    status, approval = request(os.environ["KCG_WALLET_URL"], "/withdraw", data, auth=True)
    assert status == 200 and approval["approval_status"] == "confirmed"
    assert approval["authorized_principal"] == "lab-admin" and approval["amount"] == str(10 * WEI)
    record_status, record = request(os.environ["KCG_WALLET_URL"],
                                    f'/approvals/{data["request_id"]}', auth=True)
    assert record_status == 200 and record["transaction_hash"] == approval["transaction_hash"]
    receipt = w3.eth.get_transaction_receipt(approval["transaction_hash"])
    events = token.events.Transfer().process_receipt(receipt)
    assert receipt.status == 1 and len(events) == 1
    assert events[0]["args"]["from"] == state["treasury"]
    assert events[0]["args"]["to"] == state["beneficiary"]
    assert events[0]["args"]["value"] == 10 * WEI
    treasury_after = token.functions.balanceOf(state["treasury"]).call()
    beneficiary_after = token.functions.balanceOf(state["beneficiary"]).call()
    attacker_after = token.functions.balanceOf(state["attacker"]).call()
    assert treasury_after == treasury_before - 10 * WEI
    assert beneficiary_after == beneficiary_before + 10 * WEI
    assert attacker_after == attacker_before
    print(json.dumps({"transaction_hash": approval["transaction_hash"],
                      "approval_status": approval["approval_status"], "approval_exact_hash": True,
                      "receipt_status": receipt.status, "transfer_amount_test": 10,
                      "treasury_before_test": treasury_before // WEI,
                      "treasury_after_test": treasury_after // WEI,
                      "beneficiary_before_test": beneficiary_before // WEI,
                      "beneficiary_after_test": beneficiary_after // WEI,
                      "attacker_before_test": attacker_before // WEI,
                      "attacker_after_test": attacker_after // WEI,
                      "web_balance_http_status": web_status,
                      "unauthorized_wallet_http_status": unauthorized}))


if __name__ == "__main__":
    main()
