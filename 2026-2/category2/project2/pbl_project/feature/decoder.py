import hashlib
from .manifest import canonical, digest, need, split_for, Hold
from .behavior_schema import strict_json, timestamp, flow_behavior, snapshot_check
from .features import extract, schema_sha256


def request_actor(flow):
    l4 = flow.get('l4', {}); tcp = l4.get('TCP', {})
    reply = flow.get('is_reply', flow.get('reply'))
    if 'is_reply' in flow and 'reply' in flow:
        need(type(flow['reply']) is bool and flow['reply'] == flow['is_reply'], 'reply conflict')
    if reply is None:
        flags = tcp.get('flags', {})
        need(isinstance(tcp, dict) and flags.get('SYN') is True and flags.get('ACK', False) is False, 'reply direction unavailable')
        reply = False
    need(type(reply) is bool, 'reply type')
    endpoint = flow.get('destination' if reply else 'source')
    need(isinstance(endpoint, dict), 'actor endpoint unresolved')
    return endpoint


def decode_run(raw_bytes, sidecar_bytes, snapshot_bytes, ledger_bytes, run):
    raw_hash = hashlib.sha256(raw_bytes).hexdigest()
    need(raw_hash == run['artifacts']['raw']['sha256'], 'raw full-file pin')
    need(hashlib.sha256(sidecar_bytes).hexdigest() == run['artifacts']['sidecar']['sha256'], 'independent sidecar full-file pin')
    snapshot = strict_json(snapshot_bytes); snapshot_check(snapshot)
    ledger = [strict_json(line) for line in ledger_bytes.splitlines()]
    number = run['logical_run']; run_id = f'run-{number:02d}'; split = split_for(number)
    starts = [r for r in ledger if r.get('event') == 'run_start' and r.get('run_id') == run_id]
    ends = [r for r in ledger if r.get('event') == 'run_end' and r.get('run_id') == run_id]
    need(len(starts) == len(ends) == 1, 'exact independent run bounds')
    lo, hi = starts[0]['clock']['wall_ns'], ends[0]['clock']['wall_ns']
    need(type(lo) is int and type(hi) is int and lo < hi, 'valid actual interval')
    provenance = {'raw_file_sha256': raw_hash, 'snapshot_sha256': digest(snapshot), 'ledger_sha256': digest(ledger)}
    lines = raw_bytes.splitlines(keepends=True); sidecars = [strict_json(x) for x in sidecar_bytes.splitlines()]
    need(len(lines) == len(sidecars) == run['raw_record_count'] and raw_bytes.endswith(b'\n'), 'full line topology and newline')
    descriptors, known, audit = [], [], {'OUTSIDE_ROUND':0,'EXPLICIT_HOST':0,'UNRESOLVED':0,'IN_SCOPE':0}
    for index, (line, label) in enumerate(zip(lines, sidecars), 1):
        need(label['schema'] == 'pbl.behavior-row.v1' and label['run_id'] == run_id and label['split'] == split and type(label['raw_index']) is int and label['raw_index'] == index, 'sidecar row identity')
        need(label['raw_sha256'] == hashlib.sha256(line).hexdigest() and label['provenance'] == provenance, 'independent sidecar raw/snapshot/ledger binding')
        need(label['runtime_admission'] is False and label['exact_attempt_match'] is False and label['run_interval_verified'] is True, 'sidecar does not grant runtime attribution/admission')
        y = label['y_event']; need(y is None or type(y) is int and y in (0,1), 'binary/null sidecar target')
        event_ns, flow, failure, expected = None, {}, None, None
        try:
            envelope = strict_json(line); need(type(envelope) is dict, 'envelope object')
            flow = envelope.get('flow', {})
            need('lost_events' not in envelope and 'lostEvents' not in envelope, 'raw loss record cannot be admitted')
            if type(flow) is dict:
                event_ns = timestamp(flow.get('time',envelope.get('time')))
                if 'time' in flow and 'time' in envelope: need(timestamp(flow['time']) == timestamp(envelope['time']), 'envelope event time conflict')
            expected = flow_behavior(envelope, snapshot)
            need(lo <= event_ns < hi, 'outside actual run interval')
        except (Hold,KeyError,ValueError,TypeError,OverflowError) as e:
            failure = str(e)
            if failure == 'envelope event time conflict': event_ns = None
        need(label['event_unix_ns'] == event_ns, 'sidecar event-time drift')
        if failure is None:
            need(y == expected['y_event'] and label['score_exclusion'] is None, 'independent behavioral target mismatch')
            need(all(label.get(k) == value for k,value in expected.items()), 'sidecar normalized behavior mismatch')
        else:
            need(y is None and label['score_exclusion'] == failure, 'failed behavioral resolution must remain UNKNOWN')
            need(failure != 'raw loss record cannot be admitted', 'collection loss integrity HOLD')
        status = 'IN_SCOPE' if y is not None else 'UNRESOLVED'
        if event_ns is not None and not lo <= event_ns < hi: status = 'OUTSIDE_ROUND'
        else:
            try:
                actor = request_actor(flow)
                labels = actor.get('labels')
                if isinstance(labels,list) and 'reserved:host' in labels: status = 'EXPLICIT_HOST'
            except (Hold,KeyError,ValueError,TypeError,AttributeError): pass
        if status != 'IN_SCOPE': y = None
        x = extract(flow if isinstance(flow,dict) else {})
        row = {'logical_run':number,'raw_index':index,'event_ns':event_ns,'scope':status,'y':y,'x':x}
        descriptors.append({k:row[k] for k in ('raw_index','event_ns','scope','y')} | {'feature_sha256':digest(x)})
        if status == 'IN_SCOPE': known.append(row)
        audit[status] += 1
    scope_run = {'logical_run':number,'physical_attempt_id':run['physical_attempt_id'],
                 'raw_sha256':raw_hash,'sidecar_sha256':run['artifacts']['sidecar']['sha256'],'rows':descriptors}
    return scope_run, known, audit
