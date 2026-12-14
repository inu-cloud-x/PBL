from fractions import Fraction
import math

MODEL_TASK = {'RF': 'event', 'XGB': 'event', 'ModernTCN': 'K5', 'iTransformer': 'K5'}
MODEL_SEED = 20261114
THRESHOLDS = tuple(range(5, 96, 5))
CAPS = {'RF': (8, 3), 'XGB': (10, 3), 'ModernTCN': (50, 7), 'iTransformer': (50, 7)}


class Hold(RuntimeError):
    pass


def need(ok, message):
    if not ok:
        raise Hold(message)


def validate_probabilities(labels, scores):
    need(len(labels) == len(scores) > 0 and all(type(v) in (int, float) and math.isfinite(v) and 0 <= v <= 1 for v in scores), 'probability vector')


def metrics(labels, scores, threshold):
    need(threshold in THRESHOLDS and type(threshold) is int, 'predeclared threshold')
    validate_probabilities(labels, scores)
    need(all(type(y) is int and y in (0, 1) for y in labels), 'binary labels')
    tn = fp = fn = tp = 0
    for y, score in zip(labels, scores):
        prediction = score >= threshold / 100
        tn += int(y == 0 and not prediction)
        fp += int(y == 0 and prediction)
        fn += int(y == 1 and not prediction)
        tp += int(y == 1 and prediction)
    positive, negative = tp + fn, tn + fp
    return {'n': len(labels), 'TP': tp, 'TN': tn, 'FP': fp, 'FN': fn,
            'positive': positive, 'negative': negative,
            'F1': 2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else None,
            'FPR': fp / negative if negative else None,
            'FNR': fn / positive if positive else None,
            'recall': tp / positive if positive else None,
            'precision': tp / (tp + fp) if tp + fp else None,
            'log_loss': -math.fsum(y * math.log(max(1e-15, min(1 - 1e-15, p))) +
                          (1 - y) * math.log(1 - max(1e-15, min(1 - 1e-15, p)))
                          for y, p in zip(labels, scores)) / len(labels)}


def rank_key(record, threshold):
    need(record['positive'] > 0 and record['negative'] > 0, 'selection requires both classes')
    return (Fraction(2 * record['TP'], 2 * record['TP'] + record['FP'] + record['FN']),
            -Fraction(record['FP'], record['FP'] + record['TN']), threshold)


def select_model(model, fit, tune, backend, guard):
    task = MODEL_TASK.get(model)
    need(task is not None and fit.task == tune.task == task, 'model task')
    fit.validate(); tune.validate()
    need(not set(fit.runs) & set(tune.runs), 'fit/tune disjoint')
    cap, patience = CAPS[model]
    best = None
    stale = 0
    history = []
    for stage in range(1, cap + 1):
        guard('fit', stage)
        need(backend.fit_next(fit) == stage, 'native stage sequence')
        guard('predict', stage)
        scores = tuple(backend.predict(tune.values))
        threshold, record = max(((threshold, metrics(tune.labels, scores, threshold)) for threshold in THRESHOLDS),
                                key=lambda pair: rank_key(pair[1], pair[0]))
        key = rank_key(record, threshold)
        improved = best is None or key > best[0]
        guard('accept', stage)
        stale = 0 if improved else stale + 1
        history.append({'stage': stage, 'threshold_cents': threshold, 'metrics': record, 'improved': improved})
        if improved:
            saved = backend.snapshot()
            guard('snapshot', stage)
            best = (key, stage, threshold, saved)
        if stale >= patience:
            break
    need(best is not None, 'no complete stage')
    backend.restore(best[3])
    guard('restore', best[1])
    return {'stage': best[1], 'threshold_cents': best[2], 'history': history,
            'fit_membership_sha256': fit.membership_sha256, 'tune_membership_sha256': tune.membership_sha256,
            'refit_fit_tune': False}
