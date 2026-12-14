"""Summarize live defense episodes without touching frozen CP4 evidence."""

import csv
import hashlib
import json
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CONDITIONS = ("D0", "D1", "D2", "D1D2", "RESIDUAL")
CP4_HASHES = {"cp4-evaluation.json": "0e5d203a42cfde635a48c050de1d30210719d454efd50382d710a7a6781f17a0",
              "cp4-summary.json": "0fb216ba15f2ce83c1f9a238b5cf72eb8a1c19f7c54a11b90e272ae8907b4e7b"}


def frozen_cp4() -> dict:
    actual = {name: hashlib.sha256((ROOT / "results" / name).read_bytes()).hexdigest()
              for name in CP4_HASHES}
    if actual != CP4_HASHES:
        raise RuntimeError("Frozen CP4 result hash changed")
    return actual


def summarize(rows: list[dict]) -> dict:
    if len({row["episode_id"] for row in rows}) != len(rows):
        raise ValueError("Duplicate defense episode ID")
    result = {"episode_count": len(rows), "status_counts": dict(Counter(r["status"] for r in rows)),
              "conditions": {}}
    for name in CONDITIONS:
        group = [r for r in rows if r["condition"] == name]
        result["conditions"][name] = {
            "runs": len(group), "valid": sum(r["status"] == "VALID" for r in group),
            "token_mounted": sorted({r.get("token_mounted") for r in group}, key=str),
            "rbac_allowed": sorted({r.get("secret_get_rbac_allowed") for r in group}, key=str),
            "secret_get_status": sorted({r.get("secret_get_status") for r in group}, key=str),
            "unauthorized_transfers": sum(bool(r.get("unauthorized_transfer")) for r in group),
            "normal_withdrawals_confirmed": sum(r.get("normal_withdrawal", {}).get("approval_status") == "confirmed"
                                                for r in group),
            "web_sa_secret_audit_counts": [r.get("web_sa_secret_audit_count") for r in group],
        }
    return result


def main() -> None:
    hashes = frozen_cp4()
    rows = json.loads((ROOT / "results/cp5-defense.json").read_text())["episodes"]
    result = summarize(rows)
    result["cp4_frozen_sha256"] = hashes
    if result["episode_count"] != 15 or any(v["valid"] != 3 for v in result["conditions"].values()):
        raise SystemExit("Defense replication incomplete")
    (ROOT / "results/cp5-defense-summary.json").write_text(json.dumps(result, indent=2) + "\n")
    with (ROOT / "results/cp5-defense.csv").open("w", newline="") as out:
        writer = csv.DictWriter(out, fieldnames=["episode_id", "condition", "repeat", "status",
                                                  "token_mounted", "secret_get_rbac_allowed",
                                                  "secret_get_status", "web_sa_secret_audit_count",
                                                  "unauthorized_transfer", "normal_approval_status"],
                                lineterminator="\n")
        writer.writeheader()
        for row in rows:
            writer.writerow({key: row.get(key) for key in ("episode_id", "condition", "repeat", "status",
                                                           "token_mounted", "secret_get_rbac_allowed",
                                                           "secret_get_status", "web_sa_secret_audit_count",
                                                           "unauthorized_transfer")} |
                            {"normal_approval_status": row.get("normal_withdrawal", {}).get("approval_status")})
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
