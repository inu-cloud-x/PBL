"""Run fresh, isolated Kubernetes/Anvil episodes and classify collected events."""

import importlib.util
import json
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

from eth_account import Account
from detector.core import baseline, detect
from services.kcg_logging import get_logger

ROOT = Path(__file__).resolve().parents[1]
RUNTIME = ROOT / ".runtime"
log = get_logger("evaluation")
spec = importlib.util.spec_from_file_location("attack_helpers", ROOT / "scripts/test-attack.py")
attack = importlib.util.module_from_spec(spec)
spec.loader.exec_module(attack)
SCENARIOS = ["N1", "N2", "N3", "N4", "N5", "N6", "A1", "A2", "A3", "A4", "A5", "A6"]


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def action(scenario: str, state: dict) -> dict:
    if scenario in ("N1", "N2", "N4", "N5", "N6"):
        args = [str(ROOT / "scripts/with-apps.sh"), str(ROOT / ".venv/bin/python"),
                str(ROOT / "evaluation/normal_action.py"), scenario]
        if scenario == "N5":
            args.append(Account.create().address)
        return json.loads(attack.command(args, "normal action").splitlines()[-1])
    if scenario == "N3":
        # Admin identity is deliberately distinct from web-sa.
        name = attack.command(["kubectl", "-n", "wallet", "get", "secret", "treasury-key",
                               "-o", "name"], "operator read")
        assert name.strip() == "secret/treasury-key"
        return {"operator_secret_read": True}
    if scenario in ("A1", "A2", "A6"):
        attack.web_token(True)
        if scenario == "A2":
            attack.grant()
        count = 5 if scenario == "A6" else 1
        results = [attack.pod("probe", state) for _ in range(count)]
        expected = 200 if scenario == "A2" else 403
        assert all(r["secret_http_status"] == expected for r in results)
        return {"secret_http_status": expected, "attempts": count}
    if scenario in ("A3", "A5"):
        result = attack.direct_host(state)
        assert attack.approval_count(result["transaction_hash"]) == 0
        return {"transaction_hash": result["transaction_hash"], "approval_count": 0}
    if scenario == "A4":
        attack.web_token(True)
        attack.grant()
        result = attack.pod("transfer", state)
        assert result["secret_http_status"] == 200
        assert attack.approval_count(result["transaction_hash"]) == 0
        return {"transaction_hash": result["transaction_hash"], "approval_count": 0,
                "secret_http_status": 200}
    raise ValueError(scenario)


def episode(scenario: str) -> dict:
    episode_id = str(uuid.uuid4())
    record = {"episode_id": episode_id, "scenario": scenario,
              "ground_truth": "attack" if scenario.startswith("A") else "normal",
              "status": "EXECUTION_FAILED", "detected": {}}
    log.info("episode started episode_id=%s scenario=%s", episode_id, scenario)
    state = attack.reset()
    if "chain_execution_id" not in state:
        raise RuntimeError("Chain execution UUID missing after reset")
    record["chain_execution_id"] = state["chain_execution_id"]
    log.info("chain reset complete episode_id=%s chain_execution_id=%s", episode_id, state["chain_execution_id"])
    truth = RUNTIME / "ground_truth" / episode_id / "ground_truth.json"
    truth.parent.mkdir(parents=True, exist_ok=True)
    truth.write_text(json.dumps({"scenario": scenario, "ground_truth": record["ground_truth"]}) + "\n")
    try:
        pre_raw = attack.command([str(ROOT / "scripts/with-rpc.sh"), str(ROOT / ".venv/bin/python"),
                                  str(ROOT / "scripts/chain.py"), "verify"], "pre-state verification")
        pre = json.loads(pre_raw.splitlines()[-1])
        if pre["treasury_test"] != 1000 or pre["attacker_test"] != 0 or pre["deployment_receipt_status"] != 1:
            raise RuntimeError("Episode initial chain balances or deployment invalid")
        record["pre_state"] = {"treasury_test": pre["treasury_test"],
                               "attacker_test": pre["attacker_test"],
                               "deployment_receipt_status": pre["deployment_receipt_status"]}
        start = now()
        action_result = action(scenario, state)
        end = now()
        record["action"] = action_result
        log.info("action complete episode_id=%s scenario=%s tx_hash=%s",
                 episode_id, scenario, action_result.get("transaction_hash", "none"))
        try:
            cmd = [str(ROOT / "scripts/with-rpc.sh"), str(ROOT / ".venv/bin/python"),
                   "-m", "evaluation.collect", episode_id, start, end]
            if scenario == "N6":
                cmd.append("--delay-approval")
            metadata = json.loads(attack.command(cmd, "episode evidence collection").splitlines()[-1])
            record["counts"] = metadata["counts"]
            log.info("evidence collected episode_id=%s audit=%d approval=%d transfer=%d",
                     episode_id, *(metadata["counts"][k] for k in ("audit", "approval", "transfer")))
            events_file = RUNTIME / "episodes" / episode_id / "events.jsonl"
            events = [json.loads(line) for line in events_file.read_text().splitlines()]
            if scenario == "N6":
                chain_observed = [e["observed_at"] for e in events if e["kind"] == "transfer"]
                approval_observed = [e["observed_at"] for e in events if e["kind"] == "approval"]
                if chain_observed and approval_observed:
                    delay = (datetime.fromisoformat(min(approval_observed)) -
                             datetime.fromisoformat(min(chain_observed))).total_seconds()
                    record["approval_collection_delay_seconds"] = round(delay, 3)
                    if delay < 2:
                        raise RuntimeError("Approval collection was not delayed as specified")
            if scenario in ("N2", "N5", "N6", "A3", "A4", "A5") and not any(e["kind"] == "transfer" for e in events):
                raise RuntimeError("Expected Transfer/receipt absent")
            if scenario in ("N2", "N5", "N6") and not any(e["kind"] == "approval" for e in events):
                raise RuntimeError("Expected approval absent")
            if scenario in ("A1", "A2", "A4", "A6") and not any(e.get("user") == "system:serviceaccount:web:web-sa" for e in events):
                raise RuntimeError("Expected web-sa audit absent")
            if scenario == "N3" and not any(e.get("resource") == "secrets" and e.get("name") == "treasury-key" for e in events):
                raise RuntimeError("Expected operator Secret audit absent")
        except Exception as exc:
            record["status"] = "COLLECTION_FAILED"
            record["error"] = type(exc).__name__
            log.error("collection failed episode_id=%s error_type=%s", episode_id, type(exc).__name__)
            return record
        alerts = detect(events)
        alert_file = RUNTIME / "episodes" / episode_id / "alerts.jsonl"
        alert_file.write_text("".join(json.dumps(a, sort_keys=True) + "\n"
                                      for group in alerts.values() for a in group))
        log.info("alerts stored episode_id=%s path=%s", episode_id, alert_file)
        record["status"] = "VALID"
        record["alerts"] = {k: len(v) for k, v in alerts.items()}
        record["detected"] = {name: baseline(alerts, name) for name in ("B0", "B1", "B2", "P")}
        record["x01_linked"] = bool(alerts["X01"])
        # Offline batch completion time is recorded separately from event time.
        record["classified_at"] = now()
        log.info("episode classified episode_id=%s status=VALID K01=%d K02=%d B01=%d X01=%d",
                 episode_id, *(record["alerts"][k] for k in ("K01", "K02", "B01", "X01")))
        metrics = RUNTIME / "metrics" / episode_id / "metrics.json"
        metrics.parent.mkdir(parents=True, exist_ok=True)
        metrics.write_text(json.dumps({"episode_id": episode_id, "status": record["status"],
                                       "ground_truth": record["ground_truth"],
                                       "detected": record["detected"],
                                       "alerts": record["alerts"]}, indent=2) + "\n")
        return record
    except Exception as exc:
        record["error"] = type(exc).__name__
        log.error("episode failed episode_id=%s error_type=%s", episode_id, type(exc).__name__)
        return record
    finally:
        attack.revoke()
        if scenario in ("A1", "A2", "A4", "A6"):
            attack.web_token(False)


def main() -> None:
    selection = sys.argv[1:] or SCENARIOS
    if selection == ["--cp3"]:
        selection = ["N2", "A1", "A2", "A3", "A4"]
    elif selection == ["--smoke"]:
        selection = SCENARIOS
    elif selection == ["--evaluate"]:
        selection = SCENARIOS * 3
    if any(s not in SCENARIOS for s in selection):
        raise SystemExit("Unknown scenario")
    if attack.command(["kubectl", "config", "current-context"], "context") != "kind-kubechainguard":
        raise SystemExit("Wrong cluster context")
    target = ROOT / "results" / ("cp3-integration.json" if len(selection) == 5 else "cp4-evaluation.json")
    prior = json.loads(target.read_text()) if target.exists() and target.name == "cp4-evaluation.json" else {"episodes": []}
    for scenario in selection:
        record = episode(scenario)
        prior["episodes"].append(record)
        prior["updated_at"] = now()
        target.write_text(json.dumps(prior, indent=2) + "\n")
        print(f"{scenario}: {record['status']} {record.get('alerts', {})}", flush=True)
        if record["status"] != "VALID":
            raise SystemExit("Episode failed; next reset prevented. Inspect sanitized result.")
        if len(selection) == 5:
            expected = {"N2": set(), "A1": {"K01"}, "A2": {"K01"},
                        "A3": {"B01"}, "A4": {"K01", "B01", "X01"}}[scenario]
            observed = {rule for rule, count in record["alerts"].items() if count}
            if observed != expected:
                raise SystemExit(f"CP3 integration rule mismatch for {scenario}: {sorted(observed)}")
    if any(e["status"] != "VALID" for e in prior["episodes"][-len(selection):]):
        raise SystemExit("Some episodes invalid; see sanitized result")


if __name__ == "__main__":
    main()
