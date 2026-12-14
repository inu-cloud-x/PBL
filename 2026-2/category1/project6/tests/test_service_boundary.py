import importlib.util
import sqlite3
import sys
from pathlib import Path

from fastapi.testclient import TestClient


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "services"))


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


wallet = load("wallet_app", ROOT / "services/wallet-api/app.py")
dapp = load("dapp_app", ROOT / "services/dapp-api/app.py")


def test_dapp_exposes_no_withdrawal_route():
    paths = {route.path for route in dapp.app.routes}
    assert "/withdraw" not in paths
    assert "/balance/{address}" in paths


def test_wallet_rejects_unauthorized_withdrawal(tmp_path, monkeypatch):
    token_path = tmp_path / "admin-token"
    token_path.write_text("test-only-admin-token")
    monkeypatch.setattr(wallet, "ADMIN_PATH", token_path)
    request = {"request_id": "integration-request-1", "recipient": "0x1111111111111111111111111111111111111111", "amount_test": 10}
    api = TestClient(wallet.app)
    assert api.post("/withdraw", json=request).status_code == 401
    assert api.post("/withdraw", json=request, headers={"Authorization": "Bearer wrong-token"}).status_code == 401
    assert api.get("/approvals/integration-request-1").status_code == 401


def test_duplicate_request_reuses_exact_hash_without_rpc(tmp_path, monkeypatch):
    token_path = tmp_path / "admin-token"
    token_path.write_text("test-only-admin-token")
    monkeypatch.setattr(wallet, "ADMIN_PATH", token_path)
    monkeypatch.setattr(wallet, "DB_PATH", tmp_path / "approvals.db")
    recipient = "0x1111111111111111111111111111111111111111"
    tx_hash = "0x" + "a" * 64
    with wallet.db() as conn:
        conn.execute("""INSERT INTO approvals
            (approval_id, request_id, timestamp, chain_id, token_contract, treasury_address,
             recipient, amount, transaction_hash, approval_status, authorized_principal)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            ("approval-1", "integration-request-1", "2026-11-26T00:00:00Z", 31337,
             "0x2222222222222222222222222222222222222222", "0x3333333333333333333333333333333333333333",
             recipient, str(10 * 10**18), tx_hash, "confirmed", "lab-admin"))
        conn.commit()
    def rpc_must_not_run():
        raise AssertionError("duplicate request reached RPC")
    monkeypatch.setattr(wallet, "client", rpc_must_not_run)
    api = TestClient(wallet.app)
    headers = {"Authorization": "Bearer test-only-admin-token"}
    request = {"request_id": "integration-request-1", "recipient": recipient, "amount_test": 10}
    response = api.post("/withdraw", json=request, headers=headers)
    assert response.status_code == 200 and response.json()["transaction_hash"] == tx_hash
    request["amount_test"] = 11
    assert api.post("/withdraw", json=request, headers=headers).status_code == 409
    with sqlite3.connect(wallet.DB_PATH) as conn:
        assert conn.execute("SELECT COUNT(*) FROM approvals").fetchone()[0] == 1
