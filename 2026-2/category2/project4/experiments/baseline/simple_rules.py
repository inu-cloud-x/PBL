"""Simple-rule baseline: six rules per source, alone or by OR; window thresholds = training maximum.

Usage: python3 -I experiments/baseline/simple_rules.py fit --conns DIR --labels PATTERN ... --windows 5 10 30 --out FILE
       python3 -I experiments/baseline/simple_rules.py run --baseline FILE --conns DIR --window 10 --out OUT.jsonl
"""
import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))   # experiments/, for imports under python -I
from detector.connections import by_source, load_runs

MGMT_PORTS = {22, 443, 2379, 3306, 6379, 10250, 6443}   # 6443: API server after Service translation
RULES = ["new_destination", "blocked", "destination_spread", "port_spread", "management_port", "connection_count"]
WINDOW_RULES = {"destination_spread": "dst", "port_spread": "port", "connection_count": "conn"}


def dest(c):
    return f"{c['dst_kind']}:{c['dst_name']}"


def windows_of(conns, w):
    """Tumbling windows of w seconds -> {window index: [non-DNS connections]}."""
    out = defaultdict(list)
    for c in conns:
        if c["dst_kind"] != "dns":
            out[int(c["first"] // w)].append(c)
    return out


def counts(cs):
    return {"dst": len({dest(c) for c in cs}), "port": len({(c["dport"], c["proto"]) for c in cs}), "conn": len(cs)}


def fit(runs, window_sizes):
    seen = defaultdict(set)
    maxima = {str(w): {"dst": 0, "port": 0, "conn": 0} for w in window_sizes}
    for conns in runs.values():
        for src, cs in by_source(conns).items():
            for c in cs:
                if c["dst_kind"] != "dns":
                    seen[src].add(dest(c))
            for w in window_sizes:
                for win in windows_of(cs, w).values():
                    k = counts(win)
                    m = maxima[str(w)]
                    for key in m:
                        m[key] = max(m[key], k[key])
    return {"train_labels": sorted(runs), "seen_destinations": {s: sorted(v) for s, v in seen.items()},
            "thresholds": maxima, "mgmt_ports": sorted(MGMT_PORTS)}


def judge(label, conns, base, w, rules):
    th = base["thresholds"][str(w)]
    seen = {s: set(v) for s, v in base["seen_destinations"].items()}
    out = []
    for src, cs in sorted(by_source(conns).items()):
        alarms = []
        for c in cs:
            non_dns = c["dst_kind"] != "dns"
            if "new_destination" in rules and non_dns and dest(c) not in seen.get(src, set()):
                alarms.append({"by": "new_destination", "time": c["first"], "dst": dest(c)})
            if "blocked" in rules and c.get("dropped"):
                alarms.append({"by": "blocked", "time": c["first"], "dst": dest(c)})
            if "management_port" in rules and non_dns and c["dport"] in MGMT_PORTS:
                alarms.append({"by": "management_port", "time": c["first"], "dst": dest(c), "port": c["dport"]})
        for idx, win in sorted(windows_of(cs, w).items()):
            # one alarm per window, at the first connection over the threshold
            for rule, key in WINDOW_RULES.items():
                if rule not in rules:
                    continue
                for i in range(len(win)):
                    if counts(win[: i + 1])[key] > th[key]:
                        alarms.append({"by": rule, "time": win[i]["first"], "window_start": idx * w,
                                       "value": counts(win)[key], "threshold": th[key]})
                        break
        fired = sorted({a["by"] for a in alarms})
        out.append({"label": label, "source": src, "verdict": "anomaly" if fired else "normal",
                    "confidence": len(fired), "fired": fired,
                    "alarms": sorted(alarms, key=lambda a: a["time"]), "window": w, "rules": rules})
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    f = sub.add_parser("fit")
    f.add_argument("--conns", required=True)
    f.add_argument("--labels", nargs="+", required=True)
    f.add_argument("--windows", nargs="+", type=int, default=[5, 10, 30])
    f.add_argument("--out", required=True)
    r = sub.add_parser("run")
    r.add_argument("--baseline", required=True)
    r.add_argument("--conns", required=True)
    r.add_argument("--labels", nargs="*", default=[])
    r.add_argument("--window", type=int, required=True)
    r.add_argument("--rules", nargs="+", default=RULES, choices=RULES)
    r.add_argument("--out", required=True)
    args = ap.parse_args()

    if args.cmd == "fit":
        base = fit(load_runs(args.conns, args.labels), args.windows)
        Path(args.out).write_text(json.dumps(base, ensure_ascii=False, indent=1))
        print(f"# simple-rule thresholds from {len(base['train_labels'])} training runs")
        for w, m in base["thresholds"].items():
            print(f"- window {w} s: distinct destinations {m['dst']}, ports {m['port']}, connections {m['conn']}")
        return

    base = json.loads(Path(args.baseline).read_text())
    rows = []
    with open(args.out, "w", encoding="utf-8") as fh:
        for label, conns in load_runs(args.conns, args.labels).items():
            for res in judge(label, conns, base, args.window, args.rules):
                fh.write(json.dumps(res, ensure_ascii=False) + "\n")
                rows.append(res)
    flagged = {x["label"] for x in rows if x["verdict"] == "anomaly"}
    print(f"# window {args.window} s: {len({x['label'] for x in rows})} runs judged, {len(flagged)} anomalous -> {args.out}")


if __name__ == "__main__":
    main()
