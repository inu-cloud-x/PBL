"""Compute episode confusion matrices from sanitized, already collected results."""

import csv
import json
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "results/cp4-evaluation.json"


def ratio(n: int, d: int):
    return round(n / d, 4) if d else "undefined"


def summarize(episodes: list[dict]) -> dict:
    valid = [e for e in episodes if e["status"] == "VALID"]
    result = {"episode_count": len(episodes), "valid_count": len(valid),
              "status_counts": dict(Counter(e["status"] for e in episodes)),
              "per_scenario": dict(Counter(e["scenario"] for e in valid)),
              "rules": dict(Counter({rule: sum(e["alerts"][rule] for e in valid)
                                     for rule in ("K01", "K02", "B01", "X01")})),
              "baselines": {}, "x01": {"expected_A4": 0, "linked_A4": 0,
                                        "unexpected_links": 0, "duplicate_links": 0}}
    for name in ("B0", "B1", "B2", "P"):
        tp = fp = tn = fn = 0
        for e in valid:
            positive = e["ground_truth"] == "attack"
            detected = e["detected"][name]
            if positive and detected:
                tp += 1
            elif not positive and detected:
                fp += 1
            elif not positive:
                tn += 1
            else:
                fn += 1
        precision = ratio(tp, tp + fp)
        recall = ratio(tp, tp + fn)
        f1 = ratio(2 * tp, 2 * tp + fp + fn)
        result["baselines"][name] = {"TP": tp, "FP": fp, "TN": tn, "FN": fn,
                                     "precision": precision, "recall": recall, "f1": f1,
                                     "fpr": ratio(fp, fp + tn)}
    for e in valid:
        if e["scenario"] == "A4":
            result["x01"]["expected_A4"] += 1
            result["x01"]["linked_A4"] += int(e["x01_linked"])
        elif e["x01_linked"]:
            result["x01"]["unexpected_links"] += 1
        result["x01"]["duplicate_links"] += max(0, e["alerts"]["X01"] - 1)
    links = result["x01"]["linked_A4"]
    false_links = result["x01"]["unexpected_links"]
    result["x01"]["precision"] = ratio(links, links + false_links)
    result["x01"]["recall"] = ratio(links, result["x01"]["expected_A4"])
    result["n6_approval_collection_delay_seconds"] = [e["approval_collection_delay_seconds"]
                                                       for e in valid if e["scenario"] == "N6"
                                                       and "approval_collection_delay_seconds" in e]
    result["errors"] = [{"episode_id": e["episode_id"], "scenario": e["scenario"],
                         "truth": e["ground_truth"], "detected": e["detected"]}
                        for e in valid if e["ground_truth"] == "normal" and e["detected"]["P"]
                        or e["ground_truth"] == "attack" and not e["detected"]["P"]]
    result["method"] = "Offline batch analysis of fresh live episodes; latency is not measured"
    return result


def main() -> None:
    if not SOURCE.exists():
        raise SystemExit("Run make evaluate-smoke or make evaluate first")
    episodes = json.loads(SOURCE.read_text())["episodes"]
    summary = summarize(episodes)
    (ROOT / "results/cp4-summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    with (ROOT / "results/cp4-episodes.csv").open("w", newline="") as out:
        writer = csv.DictWriter(out, fieldnames=["episode_id", "scenario", "status", "ground_truth",
                                                  "B0", "B1", "B2", "P", "X01"],
                                lineterminator="\n")
        writer.writeheader()
        for e in episodes:
            writer.writerow({"episode_id": e["episode_id"], "scenario": e["scenario"],
                             "status": e["status"], "ground_truth": e["ground_truth"],
                             **{name: e.get("detected", {}).get(name, "") for name in ("B0", "B1", "B2", "P")},
                             "X01": e.get("x01_linked", "")})
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
