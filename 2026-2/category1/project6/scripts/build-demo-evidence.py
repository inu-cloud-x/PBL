#!/usr/bin/env python3
"""Build a small recorded-demo card set from sanitized committed evidence."""

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    cp4 = json.loads((ROOT / "results/cp4-evaluation.json").read_text())["episodes"]
    cp5 = json.loads((ROOT / "results/cp5-defense.json").read_text())["episodes"]
    cards = []
    for condition in ("D0", "D1", "D2", "D1D2", "RESIDUAL"):
        row = next(e for e in cp5 if e["condition"] == condition and e["status"] == "VALID")
        cards.append({"source": "results/cp5-defense.json", "episode_id": row["episode_id"],
                      "condition": condition, "token_mounted": row["token_mounted"],
                      "secret_get_status": row["secret_get_status"],
                      "web_sa_secret_audit_count": row["web_sa_secret_audit_count"],
                      "unauthorized_transfer": row["unauthorized_transfer"],
                      "post_attack_balances": row["post_attack_balances"],
                      "normal_approval_status": row["normal_withdrawal"]["approval_status"],
                      "normal_receipt_status": row["normal_withdrawal"]["receipt_status"]})
    x01 = next(e for e in cp4 if e["scenario"] == "A4" and e["x01_linked"])
    cards.append({"source": "results/cp4-evaluation.json", "episode_id": x01["episode_id"],
                  "condition": "A4 detection", "alerts": x01["alerts"]})
    target = ROOT / "presentation/recorded-demo.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps({"mode": "Recorded Demo", "cards": cards}, indent=2) + "\n")
    print(f"Recorded Demo cards: {len(cards)}")


if __name__ == "__main__":
    main()
