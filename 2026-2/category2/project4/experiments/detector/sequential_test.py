"""Sequential test on allowed-path connection outcomes per source: Threshold Random Walk (Jung et al. 2004).

Success = connection with data; failure = no data or not established.
TRW defaults: theta0 0.8, theta1 0.2, alpha 0.01, beta 0.99.
"""
import math

ALLOWED_CATS = ("data", "no-data", "fail")
SUCCESS_CATS = ("data",)


def judge(conns, params):
    """conns: one source's judged connections in time order; params: theta0, theta1, alpha, beta."""
    th0, th1 = params["theta0"], params["theta1"]
    weight = {"success": math.log(th1 / th0), "failure": math.log((1 - th1) / (1 - th0))}
    upper = math.log(params["beta"] / params["alpha"])
    lower = math.log((1 - params["beta"]) / (1 - params["alpha"]))
    score, items, alarms, normal_resets = 0.0, [], [], 0
    seen_success = set()
    for c in conns:
        cat = c["category"]
        if cat not in ALLOWED_CATS:
            continue
        ev = "success" if cat in SUCCESS_CATS else "failure"
        if ev == "success":
            # a success counts once per destination and port until the test decides
            key = (c["dst_kind"], c["dst_name"], c["dport"], c["proto"])
            if key in seen_success:
                continue
            seen_success.add(key)
        score += weight[ev]
        items.append({"term": round(weight[ev], 2), "evidence": ev, "category": cat,
                      "dst": f"{c['dst_kind']}:{c['dst_name']}", "port": f"{c['dport']}/{c['proto']}",
                      "time": c["first"], "refs": c["refs"][:5]})
        if score >= upper:
            alarms.append({"score": round(score, 2), "upper": round(upper, 2), "items": items})
            score, items, seen_success = 0.0, [], set()
        elif score <= lower:
            normal_resets += 1
            score, items, seen_success = 0.0, [], set()
    return {"anomaly": bool(alarms), "alarms": alarms, "normal_resets": normal_resets,
            "final_score": round(score, 2), "weights": {k: round(v, 3) for k, v in weight.items()},
            "upper": round(upper, 3), "lower": round(lower, 3)}
