"""Metrics are computed from valid episode outcomes, not inferred labels."""

from evaluation.report import summarize


def record(scenario, truth, prediction, status="VALID"):
    return {"episode_id": scenario, "scenario": scenario, "ground_truth": truth,
            "status": status, "detected": {name: prediction for name in ("B0", "B1", "B2", "P")},
            "alerts": {name: 0 for name in ("K01", "K02", "B01", "X01")},
            "x01_linked": False}


def test_confusion_matrix_and_invalid_exclusion():
    episodes = [record("A1", "attack", True), record("A2", "attack", False),
                record("N1", "normal", True), record("N2", "normal", False),
                record("A3", "attack", True, "COLLECTION_FAILED")]
    result = summarize(episodes)
    assert result["valid_count"] == 4
    assert result["baselines"]["P"] == {"TP": 1, "FP": 1, "TN": 1, "FN": 1,
                                           "precision": 0.5, "recall": 0.5,
                                           "f1": 0.5, "fpr": 0.5}
    assert result["baselines"]["B2"] == result["baselines"]["P"]


def test_zero_denominator_undefined():
    result = summarize([])["baselines"]["P"]
    assert all(result[key] == "undefined" for key in ("precision", "recall", "f1", "fpr"))
