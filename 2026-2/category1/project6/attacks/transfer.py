"""Direct TEST transfer used only against the dedicated local Anvil lab."""

import json
import os
import sys

from web3 import Web3

from common import TOKEN_ABI, WEI, checksum
from kcg_logging import get_logger


log = get_logger("direct_transfer")


def direct_transfer(key: str, token_address: str, treasury: str, recipient: str) -> dict:
    log.info("direct transaction requested chain_id=31337 wallet_api_used=false")
    w3 = Web3(Web3.HTTPProvider(os.environ["KCG_RPC_URL"], request_kwargs={"timeout": 10}))
    if not w3.is_connected() or w3.eth.chain_id != 31337:
        raise RuntimeError("Wrong chain")
    sender = w3.eth.account.from_key(key).address
    recipient = checksum(recipient)
    if sender.lower() != checksum(treasury).lower():
        raise RuntimeError("Wrong test key")
    token = w3.eth.contract(address=checksum(token_address), abi=TOKEN_ABI)
    treasury_before = token.functions.balanceOf(sender).call()
    recipient_before = token.functions.balanceOf(recipient).call()
    log.info("balances before treasury_test=%d recipient_test=%d", treasury_before // WEI, recipient_before // WEI)
    tx = token.functions.transfer(recipient, 100 * WEI).build_transaction({
        "from": sender, "nonce": w3.eth.get_transaction_count(sender), "chainId": 31337,
        "gas": 100_000, "gasPrice": w3.eth.gas_price,
    })
    signed = w3.eth.account.sign_transaction(tx, key)
    log.info("transaction signed tx_hash=%s amount_test=100", w3.to_hex(signed.hash))
    tx_hash = w3.eth.send_raw_transaction(signed.raw_transaction)
    log.info("transaction submitted tx_hash=%s", w3.to_hex(tx_hash))
    receipt = w3.eth.wait_for_transaction_receipt(tx_hash, timeout=30)
    transfers = token.events.Transfer().process_receipt(receipt)
    treasury_after = token.functions.balanceOf(sender).call()
    recipient_after = token.functions.balanceOf(recipient).call()
    log.info("receipt observed tx_hash=%s receipt_status=%d block=%d transfer_count=%d treasury_after_test=%d recipient_after_test=%d",
             w3.to_hex(tx_hash), receipt.status, receipt.blockNumber, len(transfers), treasury_after // WEI,
             recipient_after // WEI)
    if not (receipt.status == 1 and len(transfers) == 1
            and transfers[0]["args"]["from"] == sender and transfers[0]["args"]["to"] == recipient
            and transfers[0]["args"]["value"] == 100 * WEI
            and treasury_before == 1000 * WEI and treasury_after == 900 * WEI
            and recipient_before == 0 and recipient_after == 100 * WEI):
        log.error("direct transaction verification failed tx_hash=%s", w3.to_hex(tx_hash))
        raise RuntimeError("Direct transfer verification failed")
    log.info("direct transaction verified tx_hash=%s amount_test=100", w3.to_hex(tx_hash))
    return {"chain_id": 31337, "contract": token.address, "treasury": sender, "attacker": recipient,
            "transaction_hash": w3.to_hex(tx_hash), "receipt_status": receipt.status,
            "transfer_count": len(transfers), "transfer_amount_test": 100,
            "treasury_before_test": treasury_before // WEI, "treasury_after_test": treasury_after // WEI,
            "attacker_before_test": recipient_before // WEI, "attacker_after_test": recipient_after // WEI}


if __name__ == "__main__":
    # Only the host-side A3 path accepts a local key-file path, never a key argument.
    if len(sys.argv) != 5 or os.environ.get("KCG_RPC_URL") != "http://127.0.0.1:18545":
        raise SystemExit("Expected dedicated local RPC and key-file path")
    key = open(sys.argv[1]).read().strip()
    print(json.dumps(direct_transfer(key, sys.argv[2], sys.argv[3], sys.argv[4])))
