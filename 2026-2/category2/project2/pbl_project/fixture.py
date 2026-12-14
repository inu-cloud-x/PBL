import copy
import datetime
from hashlib import sha256
from pathlib import Path
from .feature.manifest import canonical, need
from .feature.behavior_schema import label


def timestamp(value):
    return datetime.datetime.fromtimestamp(value // 10**9, datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%S') + f'.{value % 10**9:09d}Z'


def create(directory, *, split=None):
    root = Path(directory)
    need(not root.exists(), 'fixture destination must be new')
    root.mkdir(parents=True)
    ranges = {'train': (1,15), 'val': (15,19), 'sealed_test': (19,21)}
    split_name = 'train' if split is None else split
    need(split_name in ranges, 'fixture run role')
    schema = 'cloud-pbl.raw-train.v1' if split is None else 'cloud-pbl.raw-142.v1'
    manifest = {'schema': schema, 'synthetic': True, 'split': split_name, 'runs': []}
    for number in range(*ranges[split_name]):
        start = 1577836800 * 10**9 + number * 1000 * 10**9
        pods = {role: {'name': 'fixture-' + role, 'uid': 'synthetic-' + role,
                       'ip': f'192.0.2.{i}', 'container': role}
                for i, role in enumerate(('frontend', 'backend', 'db'), 1)}
        aliases = [{'ip': pod['ip'], 'protocol': 'TCP', 'port': 80, 'role': role} for role, pod in pods.items()]
        aliases.append({'ip': '198.51.100.10', 'protocol': 'TCP', 'port': 443, 'role': 'node'})
        snapshot = {'namespace': 'pbl-security', 'context': 'synthetic-offline', 'pods': pods,
                    'node_ips': ['198.51.100.10'], 'aliases': aliases,
                    'valid_from_unix_ns': start - 10**9, 'valid_to_unix_ns': start + 200 * 10**9, 'clock_error_ns': 0}
        ledger = [{'event': name, 'run_id': f'run-{number:02d}', 'clock': {'wall_ns': ns, 'mono_ns': ns - start + 10**9}}
                  for name, ns in [('run_start', start), ('run_end', start + 100 * 10**9)]]
        def endpoint(role):
            if role == 'node': return {'namespace': 'default', 'labels': ['reserved:remote-node']}
            return {'namespace': 'pbl-security', 'pod_name': pods[role]['name'], 'labels': ['k8s:app=' + role], 'workloads': [{'kind': 'Pod'}]}
        def flow(index, positive, slot):
            if positive:
                actor, target, reply = [('frontend', 'db', False), ('frontend', 'db', True), ('frontend', 'node', True), ('frontend', 'node', False), ('frontend', 'db', False)][slot]
            else:
                actor, target, reply = [('frontend', 'backend', False), ('frontend', 'backend', True), ('backend', 'db', False), ('backend', 'db', True), ('frontend', 'backend', False)][slot]
            a, b = pods[actor]['ip'], '198.51.100.10' if target == 'node' else pods[target]['ip']
            port = 443 if target == 'node' else 80
            source, dest = (target, actor) if reply else (actor, target)
            return {'time': timestamp(start + index * 10**6), 'IP': {'source': b if reply else a, 'destination': a if reply else b, 'ipVersion': 'IPv4'},
                    'source': endpoint(source), 'destination': endpoint(dest), 'traffic_direction': 'INGRESS' if reply else 'EGRESS', 'is_reply': reply,
                    'l4': {'TCP': {'source_port': port if reply else 50000, 'destination_port': 50000 if reply else port, 'flags': {'SYN': True}}},
                    'verdict': 'DROPPED' if index % 2 else 'FORWARDED', 'drop_reason_desc': 'POLICY_DENIED' if index % 2 else None,
                    'drop_reason': 133 if index % 2 else 0, 'trace_observation_point': 'TO_ENDPOINT' if index % 2 else 'FROM_ENDPOINT',
                    'trace_reason': ('NEW', 'ESTABLISHED', 'UNKNOWN')[index % 3], **({'interface': {'index': 1}} if index % 2 else {})}
        flows = [flow(i + 1, bool((i // 5) % 2), i % 5) for i in range(40)]
        unknown = flow(41, False, 0); unknown.pop('traffic_direction'); flows.append(unknown)
        host = flow(42, False, 0); host['source']['labels'] = ['reserved:host']; flows.append(host)
        for i in range(43, 46): flows.append(flow(i, False, 0))
        outside = flow(46, False, 0); outside['time'] = timestamp(start + 101 * 10**9); flows.append(outside)
        raw = b''.join(canonical({'flow': f}) + b'\n' for f in flows)
        labels = label(raw, ledger, snapshot, f'run-{number:02d}', split_name)
        contents = {'raw': raw, 'sidecar': b''.join(canonical(row) + b'\n' for row in labels),
                    'snapshot': canonical(snapshot), 'ledger': b''.join(canonical(row) + b'\n' for row in ledger)}
        run = {'logical_run': number, 'physical_attempt_id': f'synthetic-{number:02d}', 'raw_record_count': len(flows), 'files': {}}
        for role, body in contents.items():
            relative = f'run-{number:02d}/{role}.json' + ('l' if role != 'snapshot' else '')
            path = root / relative; path.parent.mkdir(exist_ok=True); path.write_bytes(body)
            run['files'][role] = {'path': relative, 'sha256': sha256(body).hexdigest()}
        metadata = {'schema': 'cloud-pbl.run.v1', 'logical_run': number, 'split': split_name,
                    'physical_attempt_id': run['physical_attempt_id']}
        (root / f'run-{number:02d}' / 'run.json').write_bytes(canonical(metadata) + b'\n')
        manifest['runs'].append(run)
    path = root / 'manifest.json'; path.write_bytes(canonical(manifest) + b'\n')
    return path
