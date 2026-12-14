"""Hubble captures -> connection records, DNS pairing window, and connection-record loaders.

Usage: python3 -I experiments/detector/connections.py preprocess RAW_DIR [LABEL ...] --out DIR [--dns-window-file FILE]
       python3 -I experiments/detector/connections.py dns-window --conns DIR --labels PATTERN ... --out FILE
"""
import argparse
import fnmatch
import gzip
import io
import json
import re
import sys
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

TARGET_NS = "pbl-security"
HAIRPIN_IP = "169.254.42.1"   # source address of a pod reaching its own Service
APISERVER_PORT = 6443         # kubernetes:443 after Service translation
POD_HASH = re.compile(r"-[a-z0-9]{8,10}-[a-z0-9]{5}$")
MAX_REFS = 50
DEFAULT_DNS_WINDOW = 2.0      # fallback when no window is given or measured
DNS_WINDOW_FLOOR = 0.1        # lower bound of the DNS window (s)

# Allowed paths from workload/network-policy.yaml: (source, destination kind, name, port, protocol)
ALLOWED_PATHS = {
    ("frontend", "dns", "*", 53, "UDP"),
    ("frontend", "dns", "*", 53, "TCP"),
    ("frontend", "workload", "backend", 80, "TCP"),
    ("backend", "dns", "*", 53, "UDP"),
    ("backend", "dns", "*", 53, "TCP"),
    ("backend", "workload", "db", 80, "TCP"),
}


# ---------------------------------------------------------------- file helpers
def open_text(path):
    """Text reader for plain or gzip-compressed files."""
    path = Path(path)
    if path.suffix == ".gz":
        return gzip.open(path, "rt", encoding="utf-8")
    return open(path, encoding="utf-8")


def write_gzip_lines(path, lines):
    """Write lines to a gzip file with mtime 0 (reproducible bytes)."""
    with open(path, "wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz:
        with io.TextIOWrapper(gz, encoding="utf-8") as fh:
            for line in lines:
                fh.write(line + "\n")


def find_files(directory, suffix):
    """{label: path} for <label><suffix> or <label><suffix>.gz files (gzip preferred)."""
    found = {}
    for path in Path(directory).glob(f"*{suffix}*"):
        for ext in (suffix + ".gz", suffix):
            if path.name.endswith(ext):
                label = path.name[: -len(ext)]
                if ".failed" not in label and (label not in found or ext.endswith(".gz")):
                    found[label] = path
                break
    return dict(sorted(found.items()))


def matches(label, patterns):
    return not patterns or any(fnmatch.fnmatch(label, p) for p in patterns)


def read_records(path):
    with open_text(path) as fh:
        return [json.loads(line) for line in fh.read().splitlines()]


def load_runs(conns_dir, patterns=()):
    """{label: judged connections sorted by time}, without "partial" ones."""
    runs = {}
    for label, path in find_files(conns_dir, ".conns.jsonl").items():
        if not matches(label, patterns):
            continue
        conns = [c for c in read_records(path) if c.get("judged") and c.get("category") != "partial"]
        conns.sort(key=lambda c: c["first"])
        runs[label] = conns
    return runs


def by_source(conns):
    """{source workload: its connections}, keeping the input order."""
    out = defaultdict(list)
    for c in conns:
        out[c["src"]].append(c)
    return out


def load_stats(conns_dir, label):
    path = Path(conns_dir, f"{label}.stats.json")
    return json.loads(path.read_text()) if path.exists() else {}


def parse_ts(s):
    s = s.rstrip("Z")
    if "." in s:
        head, frac = s.split(".")
        s = f"{head}.{frac[:6]}"
    return datetime.fromisoformat(s).timestamp()


# ---------------------------------------------------------------- endpoint naming
def load_context(raw_dir, label=None):
    """Node IP -> node name and ClusterIP -> Service name from the capture's context snapshot."""
    nodes, services = {}, {}
    ctx = Path(raw_dir, f"{label}.context.txt") if label else None
    if ctx is None or not ctx.exists():
        ctx = Path(raw_dir, "context.txt")
    if not ctx.exists():
        return nodes, services
    section = ""
    for line in ctx.read_text().splitlines():
        if line.startswith("## "):
            section = line[3:]
            continue
        cols = line.split()
        if not cols or cols[0] == "NAME":
            continue
        if section == "nodes" and len(cols) > 5:
            nodes[cols[5]] = cols[0]
        elif section.endswith("services") and len(cols) > 4 and cols[2] != "None":
            services[cols[2]] = cols[0]
    return nodes, services


def labels_of(ep):
    return ep.get("labels") or []


NS_LABEL_PREFIXES = ("k8s:io.kubernetes.pod.namespace=",
                     "k8s:io.cilium.k8s.namespace.labels.kubernetes.io/metadata.name=")


def namespace_of(ep):
    """Namespace field, or from the labels when it is empty."""
    if ep.get("namespace"):
        return ep["namespace"]
    for lab in labels_of(ep):
        for prefix in NS_LABEL_PREFIXES:
            if lab.startswith(prefix):
                return lab[len(prefix):]
    return ""


def workload_name(ep):
    """Workload name (Deployment / app label), stable across pod restarts."""
    wl = ep.get("workloads") or []
    if wl:
        return wl[0].get("name")
    for lab in labels_of(ep):
        if lab.startswith("k8s:app="):
            return lab.split("=", 1)[1]
        if lab.startswith("k8s:k8s-app="):
            return lab.split("=", 1)[1]
    if ep.get("pod_name"):
        return POD_HASH.sub("", ep["pod_name"])
    return None


def resolve(ep, ip, port, nodes, services):
    """Endpoint -> (kind, name, namespace)."""
    labs = labels_of(ep)
    reserved = {l.split(":", 1)[1] for l in labs if l.startswith("reserved:")}
    ns = namespace_of(ep)
    if "world" in reserved:
        if ip in services:                      # a ClusterIP on a port the Service does not define
            return "clusterip-undefined-port", services[ip], ""
        return "world", ip, ""
    if "kube-apiserver" in reserved and port == APISERVER_PORT:
        return "apiserver", "kube-apiserver", ""
    if reserved & {"host", "remote-node", "kube-apiserver"}:   # node (label depends on where the source runs)
        return "node", nodes.get(ip, ip), ""
    if reserved:
        return "unknown", ",".join(sorted(reserved)), ""
    name = workload_name(ep)
    if ns == "kube-system" and port == 53:
        return "dns", "coredns", ns       # one name for all DNS pods
    if name:
        return "workload", name, ns
    return "unknown", ip, ns


# ---------------------------------------------------------------- flows -> connections
def l4_info(f):
    l4 = f.get("l4", {})
    if "TCP" in l4:
        t = l4["TCP"]
        return "TCP", t.get("source_port", 0), t.get("destination_port", 0), t.get("flags", {})
    if "UDP" in l4:
        u = l4["UDP"]
        return "UDP", u.get("source_port", 0), u.get("destination_port", 0), {}
    return None, 0, 0, {}


def build_connections(capture_path, nodes, services):
    """Group flow records into connections (5-tuple in request direction)."""
    conns = {}
    stats = Counter()
    with open_text(capture_path) as fh:
        lines = fh.read().splitlines()
    for lineno, line in enumerate(lines, start=1):
        try:
            d = json.loads(line)
        except json.JSONDecodeError:
            continue
        if "lost_events" in d:                              # Hubble ring buffer overflow
            stats["lost_events"] += int(d["lost_events"].get("num_events_lost", 1))
            continue
        f = d.get("flow")
        if not f:
            continue
        if f.get("event_type", {}).get("type") == 5:        # policy-verdict events duplicate drops
            stats[f"policy_verdict:{f.get('verdict')}/{f.get('traffic_direction')}"] += 1
            continue
        proto, sport, dport, flags = l4_info(f)
        if proto is None:
            stats["non_tcp_udp"] += 1
            continue
        stats["flow_records"] += 1
        ip = f.get("IP", {})
        src_ip, dst_ip = ip.get("source", ""), ip.get("destination", "")
        src_ep, dst_ep = f.get("source", {}), f.get("destination", {})
        if f.get("is_reply") is True:
            src_ip, dst_ip, sport, dport = dst_ip, src_ip, dport, sport
            src_ep, dst_ep = dst_ep, src_ep
        if src_ip == HAIRPIN_IP:                            # merge the hairpin request with its reply
            src_ip = dst_ip
        key = (src_ip, sport, dst_ip, dport, proto)
        ts = parse_ts(f["time"])
        c = conns.get(key)
        if c is None:
            src_kind, src_name, src_ns = resolve(src_ep, src_ip, None, nodes, services)
            dst_kind, dst_name, dst_ns = resolve(dst_ep, dst_ip, dport, nodes, services)
            c = conns[key] = {
                "first": ts, "last": ts, "src": src_name, "src_kind": src_kind, "src_ns": src_ns,
                "src_ip": src_ip, "dst_kind": dst_kind, "dst_name": dst_name, "dst_ns": dst_ns,
                "dst_ip": dst_ip, "dport": dport, "proto": proto,
                "syn": False, "synack": False, "psh": False, "rst": False, "dropped": False,
                "answered": False, "drop_reasons": set(), "n_records": 0, "points": set(), "refs": [],
            }
        c["first"], c["last"] = min(c["first"], ts), max(c["last"], ts)
        c["n_records"] += 1
        c["points"].add(f.get("trace_observation_point") or "-")
        if len(c["refs"]) < MAX_REFS:
            c["refs"].append(lineno)
        if flags.get("SYN") and flags.get("ACK"):
            c["synack"] = True
        elif flags.get("SYN"):
            c["syn"] = True
        c["psh"] |= bool(flags.get("PSH"))
        c["rst"] |= bool(flags.get("RST"))
        if f.get("verdict") == "DROPPED":
            c["dropped"] = True
            c["drop_reasons"].add(f.get("drop_reason_desc", "?"))
        if proto == "UDP" and f.get("is_reply") is True:
            c["answered"] = True
    return conns, stats


def outcome(c):
    """data / no-data / fail / partial."""
    if c["proto"] == "UDP":
        return "data" if c["answered"] else "fail"
    if c["dropped"]:
        return "fail"
    if c["synack"]:
        return "data" if c["psh"] else "no-data"
    if c["syn"] or c["rst"]:
        return "fail"                     # SYN without answer, or refused
    return "partial"                      # no SYN seen: started before the capture


def is_allowed_path(c):
    # access to itself is always allowed (NetworkPolicy semantics)
    if c["dst_kind"] == "workload" and c["dst_name"] == c["src"] and c["dst_ns"] == c["src_ns"]:
        return True
    if c["dst_kind"] == "dns":
        return (c["src"], "dns", "*", c["dport"], c["proto"]) in ALLOWED_PATHS
    return (c["src"], c["dst_kind"], c["dst_name"], c["dport"], c["proto"]) in ALLOWED_PATHS


def classify(conns, dns_window):
    """Add result, judged, category and dns_before to every connection."""
    dns_times = defaultdict(list)
    for c in conns.values():
        c["result"] = outcome(c)
        c["judged"] = c["src_kind"] == "workload" and c["src_ns"] == TARGET_NS
        if not c["judged"]:
            c["excluded_reason"] = "node-origin" if c["src_kind"] == "node" else f"source:{c['src_kind']}"
            c["category"] = None
            continue
        c["excluded_reason"] = None
        c["category"] = c["result"] if is_allowed_path(c) else "violation"
        if c["dst_kind"] == "dns":
            dns_times[c["src"]].append(c["first"])
    for times in dns_times.values():
        times.sort()
    # a DNS query counts only if it follows the source's previous non-DNS connection
    others = defaultdict(list)
    for c in conns.values():
        if c["judged"] and c["dst_kind"] != "dns":
            others[c["src"]].append(c)
    for c in conns.values():
        c["dns_before"] = None
    for src, cs in others.items():
        cs.sort(key=lambda x: x["first"])
        times = dns_times.get(src, [])
        prev_first = float("-inf")
        for c in cs:
            start = max(prev_first, c["first"] - dns_window)
            lo, hi = bisect_left(times, start), bisect_right(times, c["first"])
            c["dns_before"] = hi > lo
            prev_first = c["first"]


def to_record(c, label):
    out = {k: v for k, v in c.items() if k not in ("drop_reasons", "points")}
    out["drop_reasons"] = sorted(c["drop_reasons"])
    out["points"] = sorted(c["points"])
    out["label"] = label
    return out


# ---------------------------------------------------------------- DNS window
def dns_lags(conns):
    """Lag from the latest preceding DNS query to each non-DNS connection."""
    dns_t, others = defaultdict(list), defaultdict(list)
    for c in conns:
        if not c["judged"]:
            continue
        (dns_t if c["dst_kind"] == "dns" else others)[c["src"]].append(c["first"])
    lags = []
    for src, firsts in others.items():
        firsts.sort()
        times = sorted(dns_t.get(src, []))
        prev = float("-inf")
        for t in firsts:
            cand = [d for d in times if prev <= d <= t]
            if cand:
                lags.append(t - cand[-1])
            prev = t
    return lags


def dns_window(lags, percentile=99.0, floor=DNS_WINDOW_FLOOR):
    lags = sorted(lags)
    pct = lambda q: lags[min(len(lags) - 1, int(q / 100 * len(lags)))] if lags else None
    out = {"n": len(lags), "p50": pct(50), "p90": pct(90), "p99": pct(99), "max": lags[-1] if lags else None,
           "percentile": percentile, "lag_at_percentile": pct(percentile), "floor": floor}
    out["window"] = max(out["lag_at_percentile"] or DEFAULT_DNS_WINDOW, floor)
    return out


# ---------------------------------------------------------------- CLI
def preprocess(args):
    raw_dir, out_dir = Path(args.raw_dir), Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    window = args.dns_window
    if args.dns_window_file:
        window = json.loads(Path(args.dns_window_file).read_text())["window"]
    if window is None:
        window = DEFAULT_DNS_WINDOW
    captures = find_files(raw_dir, ".jsonl")
    labels = args.labels or list(captures)
    print(f"# preprocessing {len(labels)} captures from {raw_dir} (DNS window {window} s)")
    differ = []
    for label in labels:
        nodes, services = load_context(raw_dir, label)
        conns, stats = build_connections(captures[label], nodes, services)
        classify(conns, window)
        records = [to_record(c, label) for c in sorted(conns.values(), key=lambda x: x["first"])]
        write_gzip_lines(out_dir / f"{label}.conns.jsonl.gz",
                         (json.dumps(r, ensure_ascii=False) for r in records))
        run_stats = {"label": label, "lost_events": stats["lost_events"], "flow_records": stats["flow_records"],
                     "connections": len(conns), "judged": sum(1 for c in conns.values() if c["judged"]),
                     "dns_window": window}
        meta_path = raw_dir / f"{label}.meta.json"
        if meta_path.exists():
            meta = json.loads(meta_path.read_text())
            run_stats.update({"start": meta.get("start"), "end": meta.get("end"),
                              "exit_code": meta.get("exit_code"),
                              "observer_alive_at_end": meta.get("observer_alive_at_end")})
        (out_dir / f"{label}.stats.json").write_text(json.dumps(run_stats, ensure_ascii=False))
        line = (f"- {label}: flow records {stats['flow_records']}, lost events {stats['lost_events']}, "
                f"connections {len(conns)} (judged {run_stats['judged']})")
        if args.compare:
            ref = find_files(args.compare, ".conns.jsonl").get(label)
            same = ref is not None and read_records(ref) == json.loads(json.dumps(records))
            line += "  same as reference" if same else "  DIFFERS from reference"
            if not same:
                differ.append(label)
        print(line)
    if args.compare:
        print(f"# compared with {args.compare}: {len(labels) - len(differ)} same, {len(differ)} different")
        if differ:
            sys.exit(1)


def window_cmd(args):
    runs = {label: read_records(path) for label, path in find_files(args.conns, ".conns.jsonl").items()
            if matches(label, args.labels)}
    lags = [x for conns in runs.values() for x in dns_lags(conns)]
    out = dns_window(lags, args.percentile, args.floor)
    out["train_labels"] = sorted(runs)
    Path(args.out).write_text(json.dumps(out, indent=1))
    print(f"# DNS window from {len(runs)} training runs: {out['window']} s "
          f"(p{args.percentile:g} of {out['n']} lags = {out['lag_at_percentile']} s, floor {args.floor} s)")
    used = {load_stats(args.conns, label).get("dns_window") for label in find_files(args.conns, ".conns.jsonl")}
    if args.check and used != {out["window"]}:
        print(f"# warning: connection files in {args.conns} were made with DNS window(s) {sorted(map(str, used))}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("preprocess", help="captures -> connection records")
    p.add_argument("raw_dir")
    p.add_argument("labels", nargs="*")
    p.add_argument("--out", required=True)
    p.add_argument("--dns-window", type=float, default=None, help=f"seconds (default {DEFAULT_DNS_WINDOW})")
    p.add_argument("--dns-window-file", default=None, help="JSON written by the dns-window command")
    p.add_argument("--compare", default=None, help="reference connection files to compare with")
    w = sub.add_parser("dns-window", help="DNS pairing window from normal training connections")
    w.add_argument("--conns", required=True)
    w.add_argument("--labels", nargs="+", required=True, help="glob patterns of normal training labels")
    w.add_argument("--percentile", type=float, default=99.0)
    w.add_argument("--floor", type=float, default=DNS_WINDOW_FLOOR)
    w.add_argument("--check", action="store_true",
                   help="warn if --conns was made with a different window")
    w.add_argument("--out", required=True)
    args = ap.parse_args()
    if args.cmd == "preprocess":
        preprocess(args)
    else:
        window_cmd(args)


if __name__ == "__main__":
    main()
