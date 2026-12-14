from dataclasses import dataclass
from fractions import Fraction
from hashlib import sha256
import json
import math
import random
import statistics

TRAIN = tuple(range(1, 15))
VAL = tuple(range(15, 19))
ALLOWED_RUNS = TRAIN + VAL
GROUPS = ('policy.drop_reason_desc', 'event.reply', 'policy.verdict',
          'endpoint.source_role', 'endpoint.source_workload_kinds',
          'event.trace_point', 'event.interface_present', 'policy.drop_reason',
          'event.trace_reason', 'tcp.SYN')
WIDTHS = (4, 5, 5, 7, 4, 5, 5, 2, 6, 4)
REMOVED = ('policy.drop_reason_desc', 'policy.verdict', 'policy.drop_reason')
MODEL_TASK = {'TinyEventMLP': 'event', 'TinyDSCNN': 'K5', 'TinyCausalTCN': 'K5', 'TinyGRU': 'K5'}
MODEL_SEED = 20261114
SPLIT_SEED = 20261116
THRESHOLDS = tuple(range(5, 96, 5))
CAPS = {model: (50, 7) for model in MODEL_TASK}
ARMS = ('RF10_47', 'NO_POLICY_36')


class Hold(RuntimeError):
    pass


def need(ok, message):
    if not ok:
        raise Hold(message)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'),
                      ensure_ascii=True, allow_nan=False).encode()


def pin(value):
    return sha256(canonical(value)).hexdigest()


def seed_for(*parts):
    return int(pin(parts)[:8], 16)


def _known(row):
    return row['scope'] == 'IN_SCOPE' and type(row['y']) is int and row['y'] in (0, 1)


def validate_payload(scope, rows, split, runs):
    need((split, tuple(runs)) in (('train',TRAIN),('val',VAL)) and scope['split'] == split and [r['logical_run'] for r in scope['runs']] == list(runs),
         'exact original TRAIN01-14 or VAL15-18; TEST forbidden')
    index = {}
    for run in scope['runs']:
        number = run['logical_run']
        need(type(number) is int and run['rows'], 'typed nonempty full run')
        need([r['raw_index'] for r in run['rows']] == list(range(1, len(run['rows']) + 1)),
             'complete raw topology, no selective omission')
        for row in run['rows']:
            need(set(row) == {'raw_index', 'event_ns', 'scope', 'y', 'feature_sha256'},
                 'exact topology row, no run override')
            need(row['scope'] in ('IN_SCOPE', 'UNRESOLVED', 'OUTSIDE_ROUND', 'EXPLICIT_HOST'), 'scope enum')
            need(row['y'] is None or type(row['y']) is int and row['y'] in (0, 1), 'typed binary/null label')
            need(row['scope'] == 'IN_SCOPE' or row['y'] is None, 'excluded/unresolved label')
            need(row['event_ns'] is None or type(row['event_ns']) is int and row['event_ns'] >= 0, 'clock')
            index[number, row['raw_index']] = row
    observed = set()
    for row in rows:
        identity = (row['logical_run'], row['raw_index'])
        need(all(type(v) is int for v in identity) and identity not in observed and identity in index,
             'exact unique TRAIN event identity')
        source = index[identity]
        need(_known(source), 'only known in-scope rows may carry X')
        need(all(type(row[k]) is type(source[k]) and row[k] == source[k] for k in ('scope', 'event_ns', 'y')),
             'scope/clock/target differs from authenticated topology')
        need(pin(row['x']) == source['feature_sha256'], 'feature map differs from authenticated topology')
        for group in GROUPS:
            need(group in row['x'] and group + '.__missing' in row['x'], 'complete group plus missingness')
            value, missing = row['x'][group], row['x'][group + '.__missing']
            need(type(missing) in (int, float) and missing == float(value is None), 'missingness semantics')
            if group == 'policy.drop_reason':
                need(value is None or type(value) in (int, float) and math.isfinite(value), 'finite numeric')
            else:
                need(value is None or isinstance(value, str) and value not in ('<MISSING>', '<OOV>'),
                     'categorical tokens')
        observed.add(identity)
    need(observed == {key for key, row in index.items() if _known(row)}, 'all known original TRAIN rows exactly once')
    return index


@dataclass(frozen=True)
class Transform:
    state_bytes: bytes

    @property
    def state(self):
        return json.loads(self.state_bytes)

    @property
    def sha256(self):
        return sha256(self.state_bytes).hexdigest()

    def apply(self, x):
        state = self.state
        output = []
        for key in sorted(state['fields']):
            spec, value = state['fields'][key], x[key]
            if spec['kind'] == 'numeric':
                need(value is None or type(value) in (int, float) and math.isfinite(value), 'finite transform input')
                output.append(0.0 if value is None else (value - spec['mean']) / spec['scale'])
            else:
                need(value is None or isinstance(value, str), 'categorical transform input')
                token = '<MISSING>' if value is None else value if value in spec['vocabulary'] else '<OOV>'
                output.extend(float(token == candidate) for candidate in ['<MISSING>', '<OOV>'] + spec['vocabulary'])
        return tuple(output)


def fit_transform(rows, fit_runs):
    fit_runs = tuple(fit_runs)
    need(fit_runs and fit_runs == tuple(sorted(set(fit_runs))) and set(fit_runs) <= set(TRAIN), 'fit runs')
    selected = tuple(row for row in rows if row['logical_run'] in fit_runs)
    need({row['logical_run'] for row in selected} == set(fit_runs), 'every fit run has known events')
    keys = sorted([key for group in GROUPS for key in (group, group + '.__missing')])
    state = {'schema': 'pbl.train-policy-ablation.fold-transform.v1', 'fit_runs': list(fit_runs),
             'fit_membership_sha256': pin(sorted((r['logical_run'], r['raw_index']) for r in selected)),
             'fields': {}, 'columns': [], 'groups': {}}
    for key in keys:
        values = [row['x'][key] for row in selected]
        numeric = key.endswith('.__missing') or key == 'policy.drop_reason'
        start = len(state['columns'])
        if numeric:
            known = [v for v in values if v is not None]
            need(all(type(v) in (int, float) and math.isfinite(v) for v in known), 'finite fit values')
            mean = math.fsum(known) / len(known) if known else 0.0
            scale = math.sqrt(math.fsum((v - mean) ** 2 for v in known) / len(known)) if known else 1.0
            state['fields'][key] = {'kind': 'numeric', 'mean': mean, 'scale': scale or 1.0}
            state['columns'].append(canonical([key, 'numeric']).decode())
        else:
            need(all(v is None or isinstance(v, str) for v in values), 'categorical fit values')
            vocabulary = sorted({v for v in values if v is not None})
            need(not set(vocabulary) & {'<MISSING>', '<OOV>'}, 'reserved encoder tokens')
            state['fields'][key] = {'kind': 'categorical', 'vocabulary': vocabulary}
            state['columns'].extend(canonical([key, 'category', value]).decode()
                                    for value in ['<MISSING>', '<OOV>'] + vocabulary)
        state['groups'].setdefault(key.removesuffix('.__missing'), []).extend(range(start, len(state['columns'])))
    actual = {group: len(state['groups'][group]) for group in GROUPS}
    mismatches = {group: {'expected': width, 'actual': actual[group]}
                  for group, width in zip(GROUPS, WIDTHS) if actual[group] != width}
    need(not mismatches, 'HOLD_FOLD_WIDTH_DRIFT:' + canonical(mismatches).decode())
    need(len(state['columns']) == 47, 'exact RF10 width')
    return Transform(canonical(state))


def canonical_records(scope):
    records = []
    for run in scope['runs']:
        number = run['logical_run']
        inside = [r for r in run['rows'] if r['scope'] not in ('OUTSIDE_ROUND', 'EXPLICIT_HOST')]
        if any(r['event_ns'] is None for r in inside):
            records.append({'run': number, 'status': 'CHRONOLOGY_HOLD', 'members': [(number, r['raw_index']) for r in inside], 'y': None})
            continue
        ordered = sorted(inside, key=lambda row: (row['event_ns'], row['raw_index']))
        segment = []

        def flush():
            for offset in range(0, len(segment), 5):
                members = segment[offset:offset + 5]
                complete = len(members) == 5
                records.append({'run': number, 'status': 'K5' if complete else 'TAIL',
                                'members': [(number, row['raw_index']) for row in members],
                                'y': int(any(row['y'] == 1 for row in members)) if complete else None})
            segment.clear()

        for row in ordered:
            if row['scope'] == 'UNRESOLVED' or row['y'] is None:
                flush()
                records.append({'run': number, 'status': 'UNKNOWN_BARRIER', 'members': [(number, row['raw_index'])], 'y': None})
            else:
                segment.append(row)
        flush()
    return records


def coverage_ledger(scope, runs):
    runs = tuple(runs)
    need(runs == tuple(sorted(set(runs))) and set(runs) <= set(ALLOWED_RUNS), 'coverage fixed TRAIN/VAL run set')
    records = canonical_records(scope)
    result = []
    for run in scope['runs']:
        number = run['logical_run']
        if number not in runs: continue
        original = run['rows']
        index = {row['raw_index']: row for row in original}
        relevant = [record for record in records if record['run'] == number]
        item = {'run': number, 'raw_events': len(original),
                'excluded_outside_round_events': sum(row['scope'] == 'OUTSIDE_ROUND' for row in original),
                'excluded_explicit_host_events': sum(row['scope'] == 'EXPLICIT_HOST' for row in original),
                'known_event_eligible': sum(_known(row) for row in original),
                'known_event_positive': sum(_known(row) and row['y'] == 1 for row in original),
                'known_event_negative': sum(_known(row) and row['y'] == 0 for row in original),
                'unknown_events': sum(row['scope'] == 'UNRESOLVED' or row['scope'] == 'IN_SCOPE' and row['y'] is None for row in original),
                'k5_eligible_windows': 0, 'k5_positive_windows': 0, 'k5_negative_windows': 0,
                'k5_used_events': 0, 'tail_events': 0,
                'unknown_barrier_events': 0, 'chronology_hold_known_events': 0,
                'chronology_hold_unknown_events': 0}
        seen = set()
        for record in relevant:
            ids = [identity[1] for identity in record['members']]
            need(not seen.intersection(ids), 'duplicate canonical ledger position')
            seen.update(ids)
            if record['status'] == 'K5':
                item['k5_eligible_windows'] += 1
                item['k5_positive_windows'] += int(record['y'] == 1)
                item['k5_negative_windows'] += int(record['y'] == 0)
                item['k5_used_events'] += len(ids)
            elif record['status'] == 'TAIL': item['tail_events'] += len(ids)
            elif record['status'] == 'UNKNOWN_BARRIER': item['unknown_barrier_events'] += len(ids)
            elif record['status'] == 'CHRONOLOGY_HOLD':
                item['chronology_hold_known_events'] += sum(_known(index[i]) for i in ids)
                item['chronology_hold_unknown_events'] += sum(not _known(index[i]) for i in ids)
            else: raise Hold('unknown canonical ledger status')
        excluded = item['excluded_outside_round_events'] + item['excluded_explicit_host_events']
        need(len(seen) + excluded == item['raw_events'], 'every raw position accounted for')
        need(item['raw_events'] == excluded + item['known_event_eligible'] + item['unknown_events'], 'raw supervised/excluded/unknown balance')
        need(item['known_event_eligible'] == item['k5_used_events'] + item['tail_events'] + item['chronology_hold_known_events'], 'known K5 use/skip balance')
        need(item['unknown_events'] == item['unknown_barrier_events'] + item['chronology_hold_unknown_events'], 'unknown chronology/barrier balance')
        need(item['k5_used_events'] == 5 * item['k5_eligible_windows'], 'K5 stride accounting')
        need(item['known_event_eligible'] == item['known_event_positive'] + item['known_event_negative'], 'event class support balance')
        need(item['k5_eligible_windows'] == item['k5_positive_windows'] + item['k5_negative_windows'], 'K5 class support balance')
        result.append(item)
    need([row['run'] for row in result] == list(runs), 'complete requested ledger runs')
    totals = {key: sum(row[key] for row in result) for key in result[0] if key != 'run'} if result else {}
    return {'runs': list(runs), 'per_run': result, 'totals': totals,
            'meaning': 'counts of original raw events; K5 chronology/tail skips are not event skips'}


@dataclass(frozen=True)
class Cohort:
    task: str
    runs: tuple
    members: tuple
    values: tuple
    labels: tuple

    @property
    def membership_sha256(self):
        return pin(self.members)

    def validate(self):
        need(self.task in ('event', 'K5') and self.runs == tuple(sorted(set(self.runs))) and
             set(self.runs) <= set(ALLOWED_RUNS), 'fixed TRAIN/VAL task/runs')
        need(len(self.members) == len(self.values) == len(self.labels) > 0, 'nonempty aligned task')
        need(all(type(y) is int and y in (0, 1) for y in self.labels) and set(self.labels) == {0, 1},
             'HOLD_MISSING_TASK_CLASS_SUPPORT')
        k = 1 if self.task == 'event' else 5
        used, widths = set(), set()
        for members, values in zip(self.members, self.values):
            need(len(members) == len(values) == k and len(set(members)) == k and not used.intersection(members), 'unique event/K5 members')
            need(len({identity[0] for identity in members}) == 1 and members[0][0] in self.runs, 'whole run membership')
            used.update(members)
            for vector in values:
                need(vector and all(type(v) in (int, float) and math.isfinite(v) for v in vector), 'finite X')
                widths.add(len(vector))
        need(len(widths) == 1, 'rectangular X')
        need({m[0][0] for m in self.members} == set(self.runs), 'every requested whole run represented')
        return self


def make_cohort(scope, rows, transform, runs, arm, task):
    need(arm in ARMS and task in ('event', 'K5'), 'declared arm and unit')
    state = transform.state
    columns = tuple(range(47)) if arm == ARMS[0] else tuple(i for i in range(47)
                       if i not in {i for group in REMOVED for i in state['groups'][group]})
    need(len(columns) == (47 if arm == ARMS[0] else 36), 'exact 47/36 projection')
    selected = [r for r in rows if r['logical_run'] in runs]
    values = {}
    for row in selected:
        encoded = transform.apply(row['x'])
        values[row['logical_run'], row['raw_index']] = tuple(encoded[i] for i in columns)
    labels = {(r['logical_run'], r['raw_index']): r['y'] for r in selected}
    if task == 'event':
        order = sorted(selected, key=lambda r: (r['logical_run'], r['event_ns'] is None, r['event_ns'] or 0, r['raw_index']))
        members = tuple(((r['logical_run'], r['raw_index']),) for r in order)
        targets = tuple(labels[member[0]] for member in members)
    else:
        records = [r for r in canonical_records(scope) if r['run'] in runs and r['status'] == 'K5']
        members = tuple(tuple(r['members']) for r in records)
        targets = tuple(r['y'] for r in records)
    matrix = tuple(tuple(values[identity] for identity in member) for member in members)
    return Cohort(task, tuple(runs), members, matrix, targets).validate()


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
    need(model in MODEL_TASK and fit.task == tune.task == MODEL_TASK[model], 'model task')
    fit.validate(); tune.validate()
    need(fit.runs == TRAIN and tune.runs == VAL and not set(fit.runs) & set(tune.runs), 'fixed original14/4 only; no CV or TRAIN+VAL refit')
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


