"""Read-only dApp API: no withdrawal endpoint or wallet credential."""

from fastapi import FastAPI, HTTPException

from common import WEI, checksum, client


app = FastAPI(title="KubeChainGuard dApp")


@app.get("/health")
def health():
    w3, _ = client()
    return {"status": "ok", "chain_id": w3.eth.chain_id}


@app.get("/balance/{address}")
def balance(address: str):
    try:
        account = checksum(address)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Invalid address") from exc
    _, token = client()
    amount = token.functions.balanceOf(account).call()
    return {"address": account, "balance_wei": str(amount), "balance_test": amount // WEI}


@app.get("/transactions/{tx_hash}")
def transaction(tx_hash: str):
    if len(tx_hash) != 66 or not tx_hash.startswith("0x"):
        raise HTTPException(status_code=400, detail="Invalid hash")
    w3, token = client()
    try:
        receipt = w3.eth.get_transaction_receipt(tx_hash)
    except Exception as exc:
        raise HTTPException(status_code=404, detail="Transaction not found") from exc
    transfers = [{"from": e["args"]["from"], "to": e["args"]["to"], "value_wei": str(e["args"]["value"])}
                 for e in token.events.Transfer().process_receipt(receipt)]
    return {"transaction_hash": tx_hash, "status": receipt.status, "block_number": receipt.blockNumber,
            "transfers": transfers}
