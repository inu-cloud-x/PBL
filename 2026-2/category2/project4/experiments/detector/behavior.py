"""Behavior-pattern judgment: activities, 6 features, k-medoids normal types, distance threshold."""
import itertools
import math
import random
from collections import Counter
from statistics import median

from detector.connections import by_source

FEATURES = ["log_uniq_dst", "log_uniq_port", "has_node", "has_apiserver", "has_other", "name_used_ratio"]
LOG_FEATURES = ("log_uniq_dst", "log_uniq_port")   # robust-standardized; the rest used as is
MAD_SCALE = 1.4826


# ---------------------------------------------------------------- activities and features
def fit_gap(runs, percentile, default):
    """Gap G: percentile of gaps between a source's consecutive connections."""
    gaps = []
    for conns in runs.values():
        for cs in by_source(conns).values():
            gaps += [b["first"] - a["first"] for a, b in zip(cs, cs[1:])]
    gaps.sort()
    if not gaps:
        return default, 0
    idx = min(len(gaps) - 1, math.ceil(percentile / 100 * len(gaps)) - 1)
    return max(gaps[idx], 1e-3), len(gaps)


def make_activities(conns, gap_g, max_n):
    """Cut a source's connections into activities at a gap > G or after N connections."""
    activities, cur = [], []
    for c in conns:
        if cur and (c["first"] - cur[-1]["first"] > gap_g or len(cur) >= max_n):
            activities.append(cur)
            cur = []
        cur.append(c)
    if cur:
        activities.append(cur)
    return activities


def raw_features(activity):
    n = len(activity)
    dsts = {(c["dst_kind"], c["dst_name"]) for c in activity}
    ports = {(c["dport"], c["proto"]) for c in activity}
    pairs = {(c["dst_kind"], c["dst_name"], c["dport"], c["proto"]) for c in activity}
    kinds = Counter(c["dst_kind"] for c in activity)
    non_dns = [c for c in activity if c["dst_kind"] != "dns"]
    name_used = (sum(1 for c in non_dns if c.get("dns_before")) / len(non_dns)) if non_dns else 1.0
    other = n - kinds["workload"] - kinds["node"] - kinds["apiserver"] - kinds["dns"]
    return {
        "log_uniq_dst": math.log1p(len(dsts)),
        "log_uniq_port": math.log1p(len(ports)),
        "has_node": float(kinds["node"] > 0),
        "has_apiserver": float(kinds["apiserver"] > 0),
        "has_other": float(other > 0),
        "name_used_ratio": name_used,
        # reported only, not features
        "n_conn": n, "uniq_pairs": len(pairs), "duration_s": round(activity[-1]["first"] - activity[0]["first"], 3),
    }


def scale(raw, scaling):
    v = []
    for f in FEATURES:
        x = raw[f]
        if f in scaling:
            x = (x - scaling[f]["med"]) / scaling[f]["mad"]
        v.append(x)
    return v


def dist(a, b):
    return math.sqrt(sum((x - y) ** 2 for x, y in zip(a, b)))


def mad_of(values, floor):
    med = median(values)
    return med, max(MAD_SCALE * median([abs(v - med) for v in values]), floor)


# ---------------------------------------------------------------- k-medoids
def kmedoids(dm, k, seed=0, iters=100):
    """Alternating k-medoids on a distance matrix, deterministic seeding."""
    n = len(dm)
    rng = random.Random(seed)
    medoids = [min(range(n), key=lambda i: sum(dm[i]))]       # most central point first
    while len(medoids) < k:                                      # k-medoids++ style seeding
        d2 = [min(dm[i][m] for m in medoids) ** 2 for i in range(n)]
        total = sum(d2)
        if total == 0:
            break
        r, acc = rng.random() * total, 0.0
        for i, w in enumerate(d2):
            acc += w
            if acc >= r:
                medoids.append(i)
                break
    for _ in range(iters):
        assign = [min(range(len(medoids)), key=lambda j: dm[i][medoids[j]]) for i in range(n)]
        new = []
        for j in range(len(medoids)):
            members = [i for i in range(n) if assign[i] == j] or [medoids[j]]
            new.append(min(members, key=lambda m: sum(dm[m][i] for i in members)))
        if new == medoids:
            break
        medoids = new
    assign = [min(range(len(medoids)), key=lambda j: dm[i][medoids[j]]) for i in range(n)]
    return medoids, assign


def silhouette(dm, assign):
    clusters = set(assign)
    if len(clusters) < 2:
        return None
    scores = []
    for i in range(len(dm)):
        own = [j for j in range(len(dm)) if assign[j] == assign[i] and j != i]
        if not own:
            scores.append(0.0)
            continue
        a = sum(dm[i][j] for j in own) / len(own)
        b = min(sum(dm[i][j] for j in range(len(dm)) if assign[j] == c) /
                sum(1 for j in range(len(dm)) if assign[j] == c) for c in clusters if c != assign[i])
        scores.append((b - a) / max(a, b) if max(a, b) > 0 else 0.0)
    return sum(scores) / len(scores)


# ---------------------------------------------------------------- fit and judgment
def fit(runs, gap_g, params):
    """Feature scaling and normal types from training activities."""
    activities, refs = [], []
    for label, conns in runs.items():
        for src, cs in by_source(conns).items():
            for a in make_activities(cs, gap_g, params["max_n"]):
                activities.append(raw_features(a))
                refs.append({"label": label, "src": src, "first": a[0]["first"], "n": len(a)})
    scaling = {}
    for f in LOG_FEATURES:
        med, mad = mad_of([r[f] for r in activities], params["feat_mad_floor"]) if activities else (0.0, 1.0)
        scaling[f] = {"med": med, "mad": mad}
    vecs = [scale(r, scaling) for r in activities]
    dm = [[dist(a, b) for b in vecs] for a in vecs]

    sil = {}
    best_k = 1
    medoids, assign = kmedoids(dm, 1) if vecs else ([], [])
    if len(vecs) >= 10:
        for k in range(2, min(params["k_max"], len(vecs) - 1) + 1):
            _, a = kmedoids(dm, k)
            s = silhouette(dm, a)
            if s is not None:
                sil[k] = round(s, 4)
        if sil:
            k_star = max(sil, key=sil.get)
            if sil[k_star] >= params["silhouette_min"]:
                best_k = k_star
                medoids, assign = kmedoids(dm, k_star)

    types = []
    for j, m in enumerate(medoids):
        members = [i for i in range(len(vecs)) if assign[i] == j]
        d = [dm[i][m] for i in members]
        med, mad = mad_of(d, params["mad_floor"])
        types.append({"type": j, "size": len(members), "medoid_vector": vecs[m],
                      "medoid_features": activities[m], "medoid_ref": refs[m], "dist_median": med, "dist_mad": mad})
    return {"feature_scaling": scaling, "n_activities": len(vecs), "k": best_k, "silhouette": sil, "types": types}


def score(raw, base):
    """(nearest normal type, anomaly score, scaled vector); MAD score as in CADE (Yang et al. 2021)."""
    vec = scale(raw, base["feature_scaling"])
    typ = min(base["types"], key=lambda ty: dist(vec, ty["medoid_vector"]))
    return typ, (dist(vec, typ["medoid_vector"]) - typ["dist_median"]) / typ["dist_mad"], vec


def explain(vec, medoid, med, mad, t):
    """Fewest features whose medoid values bring the activity back inside the type."""
    for size in range(1, len(FEATURES) + 1):
        best = None
        for subset in itertools.combinations(range(len(FEATURES)), size):
            v = list(vec)
            for i in subset:
                v[i] = medoid[i]
            a = (dist(v, medoid) - med) / mad
            if a <= t and (best is None or a < best[1]):
                best = (subset, a)
        if best:
            return [FEATURES[i] for i in best[0]]
    return FEATURES[:]


def judge(activities, base):
    """Judge one source's activities against the baseline."""
    t = base["params"]["t"]
    alarms = []
    for act in activities:
        raw = raw_features(act)
        typ, a, vec = score(raw, base)
        if a > t:
            feats = explain(vec, typ["medoid_vector"], typ["dist_median"], typ["dist_mad"], t)
            # alarm time = end of the activity
            alarms.append({"score": round(a, 2), "t": t, "type": typ["type"], "time": act[-1]["first"],
                           "activity_start": act[0]["first"], "n_conn": len(act),
                           "differs": {f: [round(raw[f], 3), round(typ["medoid_features"][f], 3)] for f in feats},
                           "nearest_normal_activity": typ["medoid_ref"]})
    return {"anomaly": bool(alarms), "alarms": alarms, "n_activities": len(activities)}
