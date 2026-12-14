"""Run-level evaluation (a run is anomalous if any source is) and CSV result tables.

Usage: python3 -I experiments/evaluation/evaluate.py score --results FILE --conns DIR --name NAME --out FILE.json
       python3 -I experiments/evaluation/evaluate.py tables --results-dir DIR --conns DIR --train PATTERN ...
"""
import argparse
import csv
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))   # experiments/, for imports under python -I
from detector import behavior
from detector.connections import by_source, find_files, load_runs, load_stats, matches, parse_ts

# evaluation scenarios in display order: (label prefix, truth, name, description)
SCENARIOS = [
    ("normal_eval_", "normal", "Base normal", "category2/normal.sh"),
    ("normal1_eval_", "normal", "Normal-1", "pod restart, then base normal"),
    ("normal2_eval_", "normal", "Normal-2", "base normal requests with random 1-10 s waits"),
    ("normal3_eval_", "normal", "Normal-3", "Normal-2 requests by 30 concurrent users"),
    ("normal4_eval_", "normal", "Normal-4", "backend restart during Normal-2 requests"),
    ("abnormal1_", "attack", "Path violation", "category2/abnormal_1.sh"),
    ("abnormal2_", "attack", "Target sweep", "category2/abnormal_2.sh"),
    ("abnormal3_", "attack", "Port scan", "category2/abnormal_3.sh"),
    ("attack1_", "attack", "Attack-1", "port scan, 15 s between attempts"),
    ("attack2_", "attack", "Attack-2", "connect-only probes of backend:80"),
    ("attack2b_", "attack", "Attack-2b", "Attack-2, 15 s between attempts"),
    ("attack3_", "attack", "Attack-3", "HTTP requests to backend:80"),
    ("attack4_", "attack", "Attack-4", "HTTP requests to the backend Pod IP"),
    ("attack4b_", "attack", "Attack-4b", "Attack-4, 15 s between attempts"),
]
JUDGMENTS = ("policy", "sequential", "behavior")
RULES = ["new_destination", "blocked", "destination_spread", "port_spread", "management_port", "connection_count"]
WINDOW_RULES = {"destination_spread", "port_spread", "connection_count"}
# simple-rule limits tested by the variants: (limit, variants, measure)
LIMIT_GROUPS = [
    ("context", ["Attack-2", "Attack-4"], "detected"),
    ("slow probe", ["Attack-2b", "Attack-4b"], "detected"),
    ("normal-like requests", ["Attack-3"], "detected"),
    ("pod restart", ["Normal-1", "Normal-4"], "false_positive"),
    ("busy normal", ["Normal-3"], "false_positive"),
]


def scenario_of(label):
    """(truth, name) of a run label, or (None, None)."""
    for prefix, truth, name, _ in SCENARIOS:
        if label.startswith(prefix):
            return truth, name
    return None, None


def ratio(a, b):
    return a / b if b else float("nan")


# ---------------------------------------------------------------- score
def score(results_path, conns_dir, patterns, name):
    per_run = defaultdict(list)
    for line in Path(results_path).read_text().splitlines():
        r = json.loads(line)
        if matches(r["label"], patterns):
            per_run[r["label"]].append(r)
    # include runs without any result line
    for label in find_files(conns_dir, ".stats.json"):
        if matches(label, patterns):
            per_run.setdefault(label, [])

    runs = []
    for label, rows in sorted(per_run.items()):
        truth, tname = scenario_of(label)
        if truth is None:
            continue
        st = load_stats(conns_dir, label)
        start = parse_ts(st["start"]) if st.get("start") else None
        end = parse_ts(st["end"]) if st.get("end") else None
        alarms = sorted((a for r in rows for a in r.get("alarms", [])), key=lambda a: a["time"])
        runs.append({
            "label": label, "truth": truth, "type": tname,
            "pred": "anomaly" if any(r["verdict"] == "anomaly" for r in rows) else "normal",
            "fired": sorted({c for r in rows for c in r.get("fired", [])}),
            "n_alarms": len(alarms),
            "alarms_by": dict(Counter(a["by"] for a in alarms)),
            "first_alarm_s": (alarms[0]["time"] - start) if (alarms and start) else None,
            "duration_s": (end - start) if (start and end) else None,
            "lost_events": st.get("lost_events"),
        })
    tp = sum(1 for r in runs if r["truth"] == "attack" and r["pred"] == "anomaly")
    fn = sum(1 for r in runs if r["truth"] == "attack" and r["pred"] == "normal")
    fp = sum(1 for r in runs if r["truth"] == "normal" and r["pred"] == "anomaly")
    tn = sum(1 for r in runs if r["truth"] == "normal" and r["pred"] == "normal")
    prec, rec = ratio(tp, tp + fp), ratio(tp, tp + fn)
    f1 = ratio(2 * prec * rec, prec + rec) if tp else 0.0
    return {"name": name, "tp": tp, "fn": fn, "fp": fp, "tn": tn, "precision": prec, "recall": rec,
            "f1": f1, "specificity": ratio(tn, tn + fp), "runs": runs}


# ---------------------------------------------------------------- tables
def normal_hours(ev):
    return sum(r["duration_s"] or 0 for r in ev["runs"] if r["truth"] == "normal") / 3600


def outcome(ev, fires=lambda r: r["pred"] == "anomaly", alarms=lambda r: r["n_alarms"]):
    """Run-level counts; fires(run) and alarms(run) select what counts."""
    att = [r for r in ev["runs"] if r["truth"] == "attack"]
    nor = [r for r in ev["runs"] if r["truth"] == "normal"]
    return {"detected": sum(map(fires, att)), "attacks": len(att),
            "false_positive_runs": sum(map(fires, nor)), "normals": len(nor),
            "false_alarms": sum(alarms(r) for r in nor), "normal_hours": normal_hours(ev)}


def without(judgment):
    """fires/alarms with one judgment removed from the OR."""
    fires = lambda r: any(j != judgment for j in r["fired"])
    alarms = lambda r: r["n_alarms"] - r["alarms_by"].get(judgment, 0)
    return fires, alarms


def by_rule(rule):
    """fires/alarms for one simple rule alone."""
    return (lambda r: rule in r["fired"]), (lambda r: r["alarms_by"].get(rule, 0))


def hits(ev, types, fires=lambda r: r["pred"] == "anomaly"):
    """(runs that fired, runs) for the given scenario names."""
    rs = [r for r in ev["runs"] if r["type"] in types]
    return sum(map(fires, rs)), len(rs)


def write_csv(path, header, rows):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(header)
        w.writerows(rows)


def rule_name(rule):
    return rule.replace("_", " ")


def behavior_counts(base, conns_dir, train_patterns, eval_labels):
    """Activities per role and how many fall inside / outside the normal range."""
    out = {}
    roles = [("train", load_runs(conns_dir, train_patterns))]
    ev = load_runs(conns_dir, eval_labels)
    for role in ("normal", "attack"):
        roles.append((role, {l: c for l, c in ev.items() if scenario_of(l)[0] == role}))
    for role, runs in roles:
        n = outside = 0
        for conns in runs.values():
            for cs in by_source(conns).values():
                for act in behavior.make_activities(cs, base["gap_g"], base["params"]["max_n"]):
                    n += 1
                    outside += behavior.score(behavior.raw_features(act), base)[1] > base["params"]["t"]
        out[role] = (n, n - outside, outside)
    return out


def tables(args):
    d = Path(args.results_dir)
    out = d / "tables"
    out.mkdir(parents=True, exist_ok=True)
    load = lambda p: json.loads(Path(p).read_text())
    ours = load(d / "evaluation" / "detector.json")
    rules = {w: load(d / "evaluation" / f"rules_w{w}.json") for w in args.windows}
    base = load(d / "baseline.json")
    methods = [("Ours", "", ours)] + [("6-rule OR", w, rules[w]) for w in args.windows]

    # run and alarm level: Ours, 6-rule OR, single rules
    rows = [(name, w, outcome(ev)) for name, w, ev in methods]
    for rule in RULES:
        for w in (args.windows if rule in WINDOW_RULES else args.windows[:1]):
            fires, alarms = by_rule(rule)
            rows.append((rule_name(rule), w if rule in WINDOW_RULES else "", outcome(rules[w], fires, alarms)))
    write_csv(out / "run_level.csv",
              ["method", "window_s", "detected", "attacks", "detection_rate", "false_positive_runs", "normals",
               "false_positive_rate"],
              [[n, w, o["detected"], o["attacks"], round(ratio(o["detected"], o["attacks"]), 3),
                o["false_positive_runs"], o["normals"], round(ratio(o["false_positive_runs"], o["normals"]), 3)]
               for n, w, o in rows])
    write_csv(out / "alarm_level.csv",
              ["method", "window_s", "false_alarms", "normal_hours", "false_alarms_per_hour"],
              [[n, w, o["false_alarms"], round(o["normal_hours"], 3), round(o["false_alarms"] / o["normal_hours"], 1)]
               for n, w, o in rows])

    # limits of the simple rules, per group of variants
    write_csv(out / "limits.csv", ["limit", "variants", "measure", "method", "window_s", "hits", "runs"],
              [[limit, "; ".join(types), measure, name, w, *hits(ev, types)]
               for limit, types, measure in LIMIT_GROUPS for name, w, ev in methods])

    # ablation: one judgment removed from the OR
    ab = []
    for judgment in ("none",) + JUDGMENTS:
        fires, alarms = without(judgment)
        o = outcome(ours, fires, alarms)
        missed = []
        for _, truth, tname, _ in SCENARIOS:
            det, n = hits(ours, [tname], fires)
            if truth == "attack" and n and det < n:
                missed.append(f"{tname} {det}/{n}")
        ab.append([judgment, o["detected"], o["attacks"], o["false_positive_runs"], o["normals"],
                   o["false_alarms"], "; ".join(missed)])
    write_csv(out / "ablation.csv", ["excluded_judgment", "detected", "attacks", "false_positive_runs", "normals",
                                     "false_alarms", "missed_attack_types"], ab)

    # sensitivity: T or N changed
    settings = [(base["params"], ours, "base")]
    for sd in sorted(p for p in (d / "sensitivity").glob("*") if (p / "evaluation.json").exists()):
        settings.append((load(sd / "baseline.json")["params"], load(sd / "evaluation.json"), ""))
    bt = base["params"]["t"]
    settings.sort(key=lambda s: (s[2] != "base", s[0]["t"] == bt, s[0]["t"], s[0]["max_n"]))
    sens = []
    for p, ev, tag in settings:
        o = outcome(ev)
        sens.append([f"T {p['t']:.1f} / N {p['max_n']}" + (" (base)" if tag else ""), p["t"], p["max_n"],
                     o["detected"], o["attacks"], o["false_positive_runs"], o["normals"], o["false_alarms"]])
    write_csv(out / "sensitivity.csv", ["setting", "t", "max_n", "detected", "attacks", "false_positive_runs",
                                        "normals", "false_alarms"], sens)

    # per scenario and method
    pt = []
    for _, truth, tname, desc in SCENARIOS:
        counts = [hits(ev, [tname]) for _, _, ev in methods]
        if counts[0][1]:
            pt.append([truth, tname, desc, counts[0][1], "detected" if truth == "attack" else "false_positive"]
                      + [c[0] for c in counts])
    write_csv(out / "per_type.csv", ["role", "type", "description", "runs", "measure", "ours"]
              + [f"rules_or_{w}s" for w in args.windows], pt)

    # every error of Ours, with the judgments that fired
    err = []
    for r in ours["runs"]:
        wrong = (r["truth"] == "normal") == (r["pred"] == "anomaly")
        if wrong:
            err.append([r["label"], r["type"], "false_positive" if r["truth"] == "normal" else "missed",
                        "; ".join(r["fired"]), r["n_alarms"],
                        "; ".join(f"{k} {v}" for k, v in sorted(r["alarms_by"].items()))])
    write_csv(out / "error_runs.csv", ["label", "type", "error", "judgments_fired", "alarms", "alarms_by_judgment"],
              err)

    # behavior pattern: activities inside / outside the normal range
    bc = behavior_counts(base, args.conns, args.train, [r["label"] for r in ours["runs"]])
    write_csv(out / "behavior_activities.csv", ["role", "activities", "inside_normal_range", "outside"],
              [[role, *bc[role]] for role in ("train", "normal", "attack")])
    print(f"# tables -> {out}: " + ", ".join(sorted(p.name for p in out.glob("*.csv"))))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("score")
    s.add_argument("--results", required=True)
    s.add_argument("--conns", required=True, help="connection directory (with <label>.stats.json)")
    s.add_argument("--labels", nargs="*", default=[], help="glob patterns; default: every evaluation label")
    s.add_argument("--name", default="detector")
    s.add_argument("--out", required=True)
    t = sub.add_parser("tables")
    t.add_argument("--results-dir", required=True)
    t.add_argument("--conns", required=True)
    t.add_argument("--train", nargs="+", required=True, help="glob patterns of the training labels")
    t.add_argument("--windows", nargs="+", type=int, default=[5, 10, 30])
    args = ap.parse_args()

    if args.cmd == "tables":
        tables(args)
        return
    ev = score(args.results, args.conns, args.labels, args.name)
    Path(args.out).write_text(json.dumps(ev, ensure_ascii=False, indent=1))
    o = outcome(ev)
    print(f"# {args.name}: detected {o['detected']}/{o['attacks']}, false-positive runs "
          f"{o['false_positive_runs']}/{o['normals']}, false alarms {o['false_alarms']} "
          f"in {o['normal_hours']:.2f} h of normal traffic")


if __name__ == "__main__":
    main()
