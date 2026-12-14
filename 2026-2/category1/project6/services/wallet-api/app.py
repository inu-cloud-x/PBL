"""Experimental administrator-gated withdrawal with durable hash-first approval."""

import hmac
import os
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from pydantic import BaseModel, Field

from common import WEI, checksum, client
from kcg_logging import get_logger, safe


app = FastAPI(title="KubeChainGuard Wallet")
log = get_logger("wallet")
LOCK = threading.Lock()
DB_PATH = Path(os.environ.get("KCG_APPROVAL_DB", "/data/approvals.db"))
ADMIN_PATH = Path(os.environ.get("KCG_ADMIN_TOKEN_FILE", "/run/secrets/admin/token"))
KEY_PATH = Path(os.environ.get("KCG_TREASURY_KEY_FILE", "/run/secrets/treasury/private_key"))


class Withdrawal(BaseModel):
    request_id: str = Field(min_length=8, max_length=80)
    recipient: str
    amount_test: int = Field(gt=0, le=1000)


def admin(request: Request, authorization: str | None = Header(default=None)) -> str:
    expected = ADMIN_PATH.read_text().strip()
    supplied = authorization[7:] if authorization and authorization.startswith("Bearer ") else ""
    if not supplied or not hmac.compare_digest(supplied, expected):
        log.warning("administrator authentication denied path=%s http_status=401", safe(request.url.path))
        raise HTTPException(status_code=401, detail="Administrator approval required")
    log.info("administrator authentication allowed path=%s", safe(request.url.path))
    return "lab-admin"


def db() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=FULL")
    conn.execute("""CREATE TABLE IF NOT EXISTS approvals (
        approval_id TEXT PRIMARY KEY, request_id TEXT UNIQUE NOT NULL, timestamp TEXT NOT NULL,
        chain_id INTEGER NOT NULL, token_contract TEXT NOT NULL, treasury_address TEXT NOT NULL,
        recipient TEXT NOT NULL, amount TEXT NOT NULL, transaction_hash TEXT UNIQUE NOT NULL,
        approval_status TEXT NOT NULL, authorized_principal TEXT NOT NULL, error TEXT
    )""")
    conn.commit()
    return conn


@app.get("/health")
def health():
    w3, _ = client()
    with db() as conn:
        conn.execute("SELECT 1")
    return {"status": "ok", "chain_id": w3.eth.chain_id}


@app.get("/approvals/{request_id}")
def approval(request_id: str, _: str = Depends(admin)):
    with db() as conn:
        row = conn.execute("SELECT * FROM approvals WHERE request_id = ?", (request_id,)).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Unknown request")
    return dict(row)


@app.post("/withdraw")
def withdraw(request: Withdrawal, principal: str = Depends(admin)):
    request_id = safe(request.request_id)
    try:
        recipient = checksum(request.recipient)
    except ValueError as exc:
        log.warning("withdrawal rejected request_id=%s reason=invalid_recipient http_status=400", request_id)
        raise HTTPException(status_code=400, detail="Invalid recipient") from exc
    log.info("withdrawal received request_id=%s recipient=%s amount_test=%d", request_id, recipient, request.amount_test)
    with LOCK:
        with db() as conn:
            old = conn.execute("SELECT * FROM approvals WHERE request_id = ?", (request.request_id,)).fetchone()
            if old is not None:
                if old["recipient"].lower() != recipient.lower() or old["amount"] != str(request.amount_test * WEI):
                    log.warning("withdrawal rejected request_id=%s reason=request_id_conflict http_status=409", request_id)
                    raise HTTPException(status_code=409, detail="Request ID reused with different parameters")
                log.info("withdrawal idempotent response request_id=%s tx_hash=%s status=%s http_status=200",
                         request_id, old["transaction_hash"], old["approval_status"])
                return dict(old)
        try:
            w3, token = client()
            key = KEY_PATH.read_text().strip()
            treasury = w3.eth.account.from_key(key).address
            if treasury.lower() != os.environ["KCG_TREASURY_ADDRESS"].lower():
                raise RuntimeError("Treasury identity mismatch")
            tx = token.functions.transfer(recipient, request.amount_test * WEI).build_transaction({
                "from": treasury, "nonce": w3.eth.get_transaction_count(treasury), "chainId": 31337,
                "gas": 100_000, "gasPrice": w3.eth.gas_price,
            })
            signed = w3.eth.account.sign_transaction(tx, key)
            tx_hash = w3.to_hex(signed.hash)
        except Exception as exc:
            log.error("withdrawal preparation failed request_id=%s error_type=%s http_status=500",
                      request_id, type(exc).__name__)
            raise
        log.info("transaction signed request_id=%s tx_hash=%s chain_id=31337", request_id, tx_hash)
        with db() as conn:
            conn.execute("""INSERT INTO approvals
                (approval_id, request_id, timestamp, chain_id, token_contract, treasury_address,
                 recipient, amount, transaction_hash, approval_status, authorized_principal)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (str(uuid.uuid4()), request.request_id, datetime.now(timezone.utc).isoformat(),
                 31337, token.address, treasury, recipient, str(request.amount_test * WEI), tx_hash,
                 "signed", principal))
            conn.commit()
        log.info("approval stored request_id=%s tx_hash=%s status=signed", request_id, tx_hash)
        try:
            broadcast_hash = w3.eth.send_raw_transaction(signed.raw_transaction)
            if w3.to_hex(broadcast_hash) != tx_hash:
                raise RuntimeError("Broadcast hash mismatch")
            log.info("transaction submitted request_id=%s tx_hash=%s", request_id, tx_hash)
            with db() as conn:
                conn.execute("UPDATE approvals SET approval_status = 'broadcast' WHERE request_id = ?", (request.request_id,))
                conn.commit()
            receipt = w3.eth.wait_for_transaction_receipt(broadcast_hash, timeout=30)
            transfers = token.events.Transfer().process_receipt(receipt)
            if receipt.status != 1 or len(transfers) != 1 or transfers[0]["args"]["to"] != recipient or transfers[0]["args"]["value"] != request.amount_test * WEI:
                raise RuntimeError("Receipt or Transfer verification failed")
            log.info("receipt verified request_id=%s tx_hash=%s receipt_status=%d block=%d transfer_count=%d amount_test=%d",
                     request_id, tx_hash, receipt.status, receipt.blockNumber, len(transfers), request.amount_test)
            status = "confirmed"
            error = None
        except Exception as exc:
            status = "needs_reconciliation"
            error = type(exc).__name__
            log.error("withdrawal processing failed request_id=%s tx_hash=%s error_type=%s",
                      request_id, tx_hash, error)
        with db() as conn:
            conn.execute("UPDATE approvals SET approval_status = ?, error = ? WHERE request_id = ?", (status, error, request.request_id))
            conn.commit()
            row = conn.execute("SELECT * FROM approvals WHERE request_id = ?", (request.request_id,)).fetchone()
        log.info("approval updated request_id=%s tx_hash=%s status=%s", request_id, tx_hash, status)
        if status != "confirmed":
            log.warning("withdrawal response request_id=%s tx_hash=%s http_status=502", request_id, tx_hash)
            raise HTTPException(status_code=502, detail="Withdrawal requires reconciliation")
        log.info("withdrawal response request_id=%s tx_hash=%s http_status=200", request_id, tx_hash)
        return dict(row)
