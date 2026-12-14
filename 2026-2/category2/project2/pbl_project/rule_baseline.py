from .split142_test import metrics


def score(part):
    rows = part["rows"]
    labels = tuple(row["y"] for row in rows)
    probabilities = tuple(float(row["x"]["policy.verdict"] == "DROPPED" and
                                row["x"]["policy.drop_reason_desc"] == "POLICY_DENIED")
                          for row in rows)
    return {"unit": "event", "threshold_cents": 50,
            "pooled": metrics(labels, probabilities, 50)}
