"""Execute one normal HTTP action with port-forwards supplied by with-apps.sh."""

import json
import os
import sys
import urllib.request
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STATE = json.loads((ROOT / ".runtime/chain-state.json").read_text())


def get(path: str) -> dict:
    with urllib.request.urlopen(os.environ["KCG_WEB_URL"] + path, timeout=30) as response:
        return json.load(response)


def main() -> None:
    scenario = sys.argv[1]
    if scenario in ("N1", "N4"):
        count = 6 if scenario == "N4" else 1
        for _ in range(count):
            assert get("/balance/" + STATE["treasury"])["balance_test"] == 1000
        result = {"http_reads": count}
    else:
        recipient = STATE["beneficiary"] if scenario != "N5" else sys.argv[2]
        data = json.dumps({"request_id": str(uuid.uuid4()), "recipient": recipient,
                           "amount_test": 10}).encode()
        request = urllib.request.Request(os.environ["KCG_WALLET_URL"] + "/withdraw", data=data,
            headers={"Content-Type": "application/json", "Authorization": "Bearer " +
                     (ROOT / ".runtime/admin.token").read_text().strip()})
        with urllib.request.urlopen(request, timeout=60) as response:
            approval = json.load(response)
        assert approval["approval_status"] == "confirmed"
        result = {"transaction_hash": approval["transaction_hash"], "approval_status": "confirmed"}
    print(json.dumps(result))


if __name__ == "__main__":
    main()
