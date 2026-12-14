import argparse
import csv
import json
import math
from pathlib import Path

from .split142_test import metrics, pin


COUNTS = ("TN", "FP", "FN", "TP")
MODELS = {"RF": "event", "XGB": "event", "TinyEventMLP": "event",
          "ModernTCN": "K5", "iTransformer": "K5", "TinyDSCNN": "K5",
          "TinyCausalTCN": "K5", "TinyGRU": "K5"}
ARMS = {"RF10_47", "NO_POLICY_36"}
RUNS = {"train": list(range(1, 15)), "val": list(range(15, 19)), "sealed_test": [19, 20]}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def verify(report, reference=None, predictions=None):
    require(report["fixed_runs"] == RUNS and report["test_loaded_after_selection"], "split or selection order")
    coverage = report["test_coverage"]["totals"]
    sizes = {"event": coverage["known_event_eligible"], "K5": coverage["k5_eligible_windows"]}
    by_run = {str(row["run"]): {"event": row["known_event_eligible"], "K5": row["k5_eligible_windows"]}
              for row in report["test_coverage"]["per_run"]}
    actual = {}
    for model, arms in report["models"].items():
        require(model in MODELS and set(arms) == ARMS, f"model or policy arms: {model}")
        require(len({arm["membership_sha256"] for arm in arms.values()}) == 1, f"policy membership: {model}")
        for arm, result in arms.items():
            unit, pooled, per_run = result["unit"], result["pooled"], result["per_run"]
            threshold = result["threshold_cents"]
            require(unit == MODELS[model] and threshold in range(5, 96, 5), f"unit or threshold: {model}/{arm}")
            require(set(per_run) == {"19", "20"} and pooled["n"] == sizes[unit], f"TEST coverage: {model}/{arm}")
            for run, cell in per_run.items():
                require(cell["n"] == by_run[run][unit] == sum(cell[k] for k in COUNTS), f"per-run size: {model}/{arm}/{run}")
            require(all(pooled[k] == sum(c[k] for c in per_run.values()) for k in COUNTS), f"pooled confusion: {model}/{arm}")
            counts = tuple(pooled[k] for k in COUNTS)
            tn, fp, fn, tp = counts
            expected = {"F1": 2*tp/(2*tp+fp+fn), "FPR": fp/(tn+fp), "FNR": fn/(tp+fn)}
            require(all(math.isclose(pooled[k], val, rel_tol=1e-12) for k, val in expected.items()), f"pooled rates: {model}/{arm}")
            actual[model, arm] = (unit, threshold, pooled["n"], *counts)
            if predictions is not None:
                scored = predictions["models"][model][arm]
                members = tuple(tuple(tuple(item) for item in row["members"]) for row in scored)
                labels = tuple(row["label"] for row in scored)
                probabilities = tuple(row["probability"] for row in scored)
                require(pin(members) == result["membership_sha256"], f"prediction membership: {model}/{arm}")
                require(metrics(labels, probabilities, threshold) == pooled, f"prediction aggregate: {model}/{arm}")
                for run in ("19", "20"):
                    idx = [i for i, ids in enumerate(members) if ids[0][0] == int(run)]
                    rescored = metrics(tuple(labels[i] for i in idx), tuple(probabilities[i] for i in idx), threshold)
                    require(rescored == per_run[run], f"prediction aggregate: {model}/{arm}/{run}")
    require(bool(actual), "no model output")
    if reference is not None:
        require(not report["synthetic"], "historical reference cannot be compared against synthetic data")
        require(set(actual) == set(reference), "historical comparison needs all 16 conditions")
    mismatches = [] if reference is None else [
        {"model": model, "arm": arm, "actual": actual[model, arm], "reference": expected}
        for (model, arm), expected in reference.items() if actual[model, arm] != expected]
    return {"conditions": len(actual), "synthetic": report["synthetic"],
            "recomputed_from_predictions": predictions is not None,
            "historical_reference_compared": reference is not None, "differences": mismatches}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("result", type=Path)
    parser.add_argument("--predictions", type=Path)
    parser.add_argument("--reference", type=Path)
    args = parser.parse_args()
    ref = None
    if args.reference:
        with args.reference.open(newline="", encoding="utf-8") as f:
            ref = {(r["model"], r["arm"]): (r["unit"], *(int(r[k]) for k in ("threshold_cents", "n", *COUNTS)))
                   for r in csv.DictReader(f)}
    pred = json.loads(args.predictions.read_text()) if args.predictions else None
    result = verify(json.loads(args.result.read_text()), ref, pred)
    print(json.dumps(result, indent=2))
    if result["differences"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
