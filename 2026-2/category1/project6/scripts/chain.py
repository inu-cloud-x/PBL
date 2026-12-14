#!/usr/bin/env python3
"""Local lab key creation, contract deployment, and chain verification."""

import json
import os
import secrets
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

from eth_account import Account
from web3 import Web3


ROOT = Path(__file__).resolve().parents[1]
RUNTIME = ROOT / ".runtime"
STATE = RUNTIME / "chain-state.json"
WEI = 10**18


def private_file(name: str, value: str) -> None:
    target = RUNTIME / name
    if target.exists():
        return
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as out:
        out.write(value)


def ensure_keys() -> dict:
    RUNTIME.mkdir(mode=0o700, exist_ok=True)
    for role in ("deployer", "treasury", "attacker"):
        if not (RUNTIME / f"{role}.key").exists():
            private_file(f"{role}.key", Account.create().key.hex())
    if not (RUNTIME / "admin.token").exists():
        private_file("admin.token", secrets.token_urlsafe(48))
    return {role: Account.from_key((RUNTIME / f"{role}.key").read_text().strip()).address
            for role in ("deployer", "treasury", "attacker")}


def connection() -> Web3:
    w3 = Web3(Web3.HTTPProvider(os.environ.get("KCG_RPC_URL", "http://127.0.0.1:18545"), request_kwargs={"timeout": 10}))
    if not w3.is_connected() or w3.eth.chain_id != 31337:
        raise RuntimeError("Expected local Anvil chainId 31337")
    if w3.eth.accounts:
        raise RuntimeError("Anvil must not expose pre-funded development accounts")
    return w3


def artifact() -> dict:
    return json.loads((ROOT / "blockchain/out/DemoToken.sol/DemoToken.json").read_text())


def deploy() -> dict:
    w3 = connection()
    addresses = ensure_keys()
    genesis = w3.eth.get_block(0)["hash"].hex()
    if STATE.exists():
        old = json.loads(STATE.read_text())
        if old["genesis_hash"] == genesis and w3.eth.get_code(old["token_contract"]):
            if "chain_execution_id" not in old:
                old["chain_execution_id"] = str(uuid.uuid4())
                STATE.write_text(json.dumps(old, indent=2) + "\n")
            if "beneficiary" not in old:
                old["beneficiary"] = Account.create().address
                STATE.write_text(json.dumps(old, indent=2) + "\n")
            print(json.dumps({"reused": True, **old}))
            return old
    for address in addresses.values():
        result = w3.provider.make_request("anvil_setBalance", [address, hex(100 * WEI)])
        if "error" in result or "result" not in result:
            raise RuntimeError("Anvil local balance setup failed")
    factory = w3.eth.contract(abi=artifact()["abi"], bytecode=artifact()["bytecode"]["object"])
    key = (RUNTIME / "deployer.key").read_text().strip()
    tx = factory.constructor(addresses["treasury"]).build_transaction({
        "from": addresses["deployer"], "nonce": w3.eth.get_transaction_count(addresses["deployer"]),
        "chainId": 31337, "gas": 2_000_000, "gasPrice": w3.eth.gas_price,
    })
    signed = w3.eth.account.sign_transaction(tx, key)
    tx_hash = w3.eth.send_raw_transaction(signed.raw_transaction)
    receipt = w3.eth.wait_for_transaction_receipt(tx_hash, timeout=30)
    if receipt.status != 1:
        raise RuntimeError("DemoToken deployment reverted")
    token = w3.eth.contract(address=receipt.contractAddress, abi=artifact()["abi"])
    event = token.events.Transfer().process_receipt(receipt)
    assert len(event) == 1 and event[0]["args"]["to"] == addresses["treasury"]
    assert event[0]["args"]["value"] == 1000 * WEI
    assert token.functions.balanceOf(addresses["treasury"]).call() == 1000 * WEI
    assert token.functions.balanceOf(addresses["attacker"]).call() == 0
    state = {"chain_id": 31337, "genesis_hash": genesis, "chain_execution_id": str(uuid.uuid4()), "token_contract": receipt.contractAddress,
             "deployer": addresses["deployer"], "treasury": addresses["treasury"],
             "attacker": addresses["attacker"], "beneficiary": Account.create().address,
             "deployment_tx": w3.to_hex(tx_hash),
             "deployed_at": datetime.now(timezone.utc).isoformat(), "initial_treasury_test": 1000,
             "initial_attacker_test": 0}
    STATE.write_text(json.dumps(state, indent=2) + "\n")
    print(json.dumps(state))
    return state


def verify() -> None:
    w3 = connection()
    state = json.loads(STATE.read_text())
    if w3.eth.get_block(0)["hash"].hex() != state["genesis_hash"]:
        raise RuntimeError("Chain reset; redeploy required")
    token = w3.eth.contract(address=state["token_contract"], abi=artifact()["abi"])
    if not w3.eth.get_code(state["token_contract"]) or token.functions.totalSupply().call() != 1000 * WEI:
        raise RuntimeError("DemoToken not deployed")
    receipt = w3.eth.get_transaction_receipt(state["deployment_tx"])
    if receipt.status != 1:
        raise RuntimeError("Deployment receipt failed")
    print(json.dumps({"chain_id": w3.eth.chain_id, "token_contract": state["token_contract"],
                      "treasury_test": token.functions.balanceOf(state["treasury"]).call() // WEI,
                      "attacker_test": token.functions.balanceOf(state["attacker"]).call() // WEI,
                      "deployment_receipt_status": receipt.status}))


if __name__ == "__main__":
    {"deploy": deploy, "verify": verify}[sys.argv[1]]()
