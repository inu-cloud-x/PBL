"""Policy-violation alert: every connection outside the allowed paths is an anomaly."""


def judge(conns):
    """conns: one source's judged connections in time order."""
    items = [{"dst": f"{c['dst_kind']}:{c['dst_name']}", "port": f"{c['dport']}/{c['proto']}",
              "result": c["result"], "time": c["first"], "refs": c["refs"][:5]}
             for c in conns if c["category"] == "violation"]
    return {"anomaly": bool(items), "items": items}
