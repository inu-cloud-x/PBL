"""Detector: policy alert, sequential test and behavior judgment per source workload, combined by OR.

Usage: python3 -I experiments/detector/detect.py fit --conns DIR --labels 'normal_train_*' ... --out baseline.json
       python3 -I experiments/detector/detect.py run --baseline FILE --conns DIR [--labels PATTERN ...] --out OUT.jsonl
"""
import argparse
import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))   # experiments/, for imports under python -I
from detector import behavior, policy_alert, sequential_test
from detector.connections import by_source, load_runs

JUDGMENTS = ("policy", "sequential", "behavior")


def fit(runs, params):
    gap_g, n_gaps = behavior.fit_gap(runs, params["g_percentile"], params["g_default"])
    counts = Counter(c["category"] for conns in runs.values() for c in conns
                     if c["category"] in sequential_test.ALLOWED_CATS)
    return {"train_labels": sorted(runs), "params": params, "category_counts": dict(counts),
            "gap_g": gap_g, "n_gaps": n_gaps, **behavior.fit(runs, gap_g, params)}


def judge_run(label, conns, base):
    out = []
    for src, cs in sorted(by_source(conns).items()):
        activities = behavior.make_activities(cs, base["gap_g"], base["params"]["max_n"])
        res = {"policy": policy_alert.judge(cs),
               "sequential": sequential_test.judge(cs, base["params"]),
               "behavior": behavior.judge(activities, base)}
        fired = [name for name in JUDGMENTS if res[name]["anomaly"]]
        # flat alarm list, same shape as the simple-rule output
        alarms = ([{"by": "policy", "time": it["time"]} for it in res["policy"]["items"]]
                  + [{"by": "sequential", "time": a["items"][-1]["time"]} for a in res["sequential"]["alarms"]]
                  + [{"by": "behavior", "time": a["time"]} for a in res["behavior"]["alarms"]])
        out.append({"label": label, "source": src, "verdict": "anomaly" if fired else "normal",
                    "confidence": len(fired), "fired": fired,
                    "alarms": sorted(alarms, key=lambda a: a["time"]), **res})
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    f = sub.add_parser("fit")
    f.add_argument("--conns", required=True)
    f.add_argument("--labels", nargs="+", required=True, help="glob patterns of normal training labels")
    f.add_argument("--out", required=True)
    f.add_argument("--alpha", type=float, default=0.01)
    f.add_argument("--beta", type=float, default=0.99)
    f.add_argument("--theta0", type=float, default=0.8, help="P(success | normal), TRW default")
    f.add_argument("--theta1", type=float, default=0.2, help="P(success | attack), TRW default")
    f.add_argument("--max-n", type=int, default=10, help="maximum connections per activity")
    f.add_argument("--g-percentile", type=float, default=99.0, help="percentile of normal gaps used as gap G")
    f.add_argument("--g-default", type=float, default=10.0, help="gap G when training data has no gaps")
    f.add_argument("--t", type=float, default=3.5, help="behavior threshold in MADs")
    f.add_argument("--k-max", type=int, default=8)
    f.add_argument("--silhouette-min", type=float, default=0.25)
    f.add_argument("--mad-floor", type=float, default=0.1, help="lower bound of a type's distance spread")
    f.add_argument("--feat-mad-floor", type=float, default=0.25, help="lower bound of MAD for log features")
    r = sub.add_parser("run")
    r.add_argument("--baseline", required=True)
    r.add_argument("--conns", required=True)
    r.add_argument("--labels", nargs="*", default=[])
    r.add_argument("--out", required=True)
    args = ap.parse_args()

    if args.cmd == "fit":
        params = {"alpha": args.alpha, "beta": args.beta, "theta0": args.theta0, "theta1": args.theta1,
                  "max_n": args.max_n, "g_percentile": args.g_percentile, "g_default": args.g_default,
                  "t": args.t, "k_max": args.k_max, "silhouette_min": args.silhouette_min,
                  "mad_floor": args.mad_floor, "feat_mad_floor": args.feat_mad_floor}
        runs = load_runs(args.conns, args.labels)
        base = fit(runs, params)
        Path(args.out).write_text(json.dumps(base, ensure_ascii=False, indent=1))
        print(f"# baseline from {len(runs)} training runs (T {params['t']:g}, N {params['max_n']})")
        print(f"- sequential test: theta0 {params['theta0']}, theta1 {params['theta1']}; "
              f"allowed-path outcomes in training {base['category_counts']}")
        print(f"- gap G {base['gap_g']:.3f} s (p{params['g_percentile']:g} of {base['n_gaps']} gaps), "
              f"activities {base['n_activities']}, k {base['k']}, silhouette {base['silhouette']}")
        for ty in base["types"]:
            print(f"  - type {ty['type']}: {ty['size']} activities, distance median {ty['dist_median']:.3f}, "
                  f"MAD {ty['dist_mad']:.3f}")
        return

    base = json.loads(Path(args.baseline).read_text())
    rows = []
    with open(args.out, "w", encoding="utf-8") as fh:
        for label, conns in load_runs(args.conns, args.labels).items():
            for res in judge_run(label, conns, base):
                fh.write(json.dumps(res, ensure_ascii=False) + "\n")
                rows.append(res)
    runs = {x["label"] for x in rows}
    flagged = {x["label"] for x in rows if x["verdict"] == "anomaly"}
    print(f"# judged {len(runs)} runs ({len(rows)} sources): {len(flagged)} runs anomalous -> {args.out}")


if __name__ == "__main__":
    main()
