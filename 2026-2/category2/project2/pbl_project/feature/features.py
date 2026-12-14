import ipaddress
import math
from urllib.parse import urlsplit
from .manifest import digest, need

SCHEMA_VERSION = 'pbl.new20.hubble-fields.v4'
NUMERIC_FIELDS = {'transport.destination_port', 'icmp.type', 'icmp.code', 'event.type', 'event.sub_type', 'policy.drop_reason',
                  'policy.ingress_allowed_count', 'policy.egress_allowed_count', 'l7.latency_ns', 'http.status', 'dns.rcode'}
FLAGS = ('FIN', 'SYN', 'RST', 'PSH', 'ACK', 'URG', 'ECE', 'CWR', 'NS')
NUMERIC_FIELDS.update({'policy.ingress_denied_count', 'policy.egress_denied_count', 'event.proxy_port',
    'dns.ttl', 'dns.answer_ip_count', 'dns.cname_count', 'dns.query_length', 'dns.query_labels',
    'http.url_length', 'http.path_depth', 'http.query_length', 'http.header_count',
    'kafka.error_code', 'kafka.api_version', 'kafka.topic_length',
    'endpoint.source_workload_count', 'endpoint.destination_workload_count'})
PORTS = {22: 'ssh', 53: 'dns', 80: 'http', 443: 'https', 2379: 'etcd', 3306: 'mysql', 6379: 'redis', 10250: 'kubelet'}
ROLES = ('frontend', 'backend', 'db')


def at(obj, *path):
    for key in path:
        if not isinstance(obj, dict) or key not in obj: return None
        obj = obj[key]
    return obj


def number(x, low=0, high=2**53):
    if isinstance(x, str) and x.isascii() and x.isdigit() and len(x) <= 20: x = int(x)
    return float(x) if type(x) in (int, float) and math.isfinite(x) and low <= x <= high else None


def boolean(x):
    if isinstance(x, dict): x = x.get('value')
    return ('true' if x else 'false') if type(x) is bool else None


def enum(x, values):
    return x if isinstance(x, str) and x in values else (None if x is None else 'OTHER')


def port_class(x):
    if isinstance(x, str) and x.isascii() and x.isdigit() and len(x) <= 5: x = int(x)
    if type(x) is not int or not 1 <= x <= 65535: return None
    return PORTS.get(x, 'system' if x < 1024 else 'registered' if x < 49152 else 'ephemeral')


def ip_scope(x):
    try:
        a = ipaddress.ip_address(x)
        return ('loopback' if a.is_loopback else 'link_local' if a.is_link_local else 'multicast' if a.is_multicast else 'unspecified' if a.is_unspecified else 'private' if a.is_private else 'public')
    except (ValueError, TypeError): return None


def endpoint_role(endpoint):
    if not isinstance(endpoint, dict): return None
    labels = endpoint.get('labels')
    if not isinstance(labels, list): return None
    values = {v.split('=', 1)[1] for v in labels if isinstance(v, str) and v.startswith(('k8s:app=', 'k8s:app.kubernetes.io/name='))}
    known = values.intersection(ROLES)
    return next(iter(known)) if len(known) == 1 else ('ambiguous' if len(known) > 1 else 'other')


def _base_extract(flow):
    need(isinstance(flow, dict), 'flow object')
    x = {}
    def add(name, value):
        x[name] = value
        x[name + '.__missing'] = 1.0 if value is None else 0.0
    l4 = flow.get('l4') if isinstance(flow.get('l4'), dict) else {}
    protocols = [p for p in ('TCP', 'UDP', 'ICMPv4', 'ICMPv6', 'SCTP') if isinstance(l4.get(p), dict)]
    proto = protocols[0] if len(protocols) == 1 else 'ambiguous' if protocols else None
    transport = l4.get(proto, {})
    add('transport.protocol', proto)
    add('transport.source_port_class', port_class(transport.get('source_port')))
    add('transport.destination_port_class', port_class(transport.get('destination_port')))
    add('transport.destination_port', number(transport.get('destination_port'), 1, 65535))
    for flag in FLAGS: add('tcp.' + flag, boolean(at(l4, 'TCP', 'flags', flag)))
    for field in ('type', 'code'): add('icmp.' + field, number(transport.get(field)) if proto in ('ICMPv4', 'ICMPv6') else None)
    for side in ('source', 'destination'):
        add('endpoint.' + side + '_ip_scope', ip_scope(at(flow, 'IP', side)))
        endpoint = flow.get(side)
        add('endpoint.' + side + '_role', endpoint_role(endpoint))
        add('endpoint.' + side + '_namespace', enum(at(flow, side, 'namespace'), ('pbl-security', 'kube-system', 'default')))
        add('endpoint.' + side + '_identity_present', boolean(at(flow, side, 'identity') is not None) if isinstance(endpoint, dict) else None)
    add('ip.version', enum(at(flow, 'IP', 'ipVersion'), ('IPv4', 'IPv6')))
    add('ip.encrypted', boolean(at(flow, 'IP', 'encrypted')))
    add('event.direction', enum(flow.get('traffic_direction'), ('INGRESS', 'EGRESS', 'TRAFFIC_DIRECTION_UNKNOWN')))
    add('event.reply', boolean(flow.get('is_reply', flow.get('reply'))))
    add('event.type', number(at(flow, 'event_type', 'type')))
    add('event.sub_type', number(at(flow, 'event_type', 'sub_type')))
    add('event.trace_point', enum(flow.get('trace_observation_point'), ('TO_PROXY', 'TO_HOST', 'TO_STACK', 'TO_OVERLAY', 'TO_ENDPOINT', 'FROM_ENDPOINT', 'FROM_PROXY', 'FROM_HOST', 'FROM_STACK', 'FROM_OVERLAY', 'FROM_NETWORK', 'TO_NETWORK', 'UNKNOWN_POINT')))
    add('policy.verdict', enum(flow.get('verdict'), ('FORWARDED', 'DROPPED', 'AUDIT', 'TRACED', 'TRANSLATED', 'ERROR', 'UNKNOWN')))


    reason = flow.get('drop_reason_desc')
    add('policy.drop_reason_desc', reason if isinstance(reason, str) and 0 < len(reason) <= 96 and all(c.isupper() or c.isdigit() or c == '_' for c in reason) else None)
    add('policy.drop_reason', number(flow.get('drop_reason')))
    match = flow.get('policy_match_type')
    add('policy.match_type', str(match) if type(match) is int and 0 <= match <= 65535 else match if isinstance(match, str) and 0 < len(match) <= 64 and all(c.isupper() or c.isdigit() or c == '_' for c in match) else None)
    for direction in ('ingress', 'egress'):
        a = flow.get(direction + '_allowed_by')
        add('policy.' + direction + '_allowed_count', float(len(a)) if isinstance(a, list) else None)
        kinds = sorted({v.get('kind') for v in a if isinstance(v, dict) and v.get('kind') in ('NetworkPolicy', 'CiliumNetworkPolicy', 'CiliumClusterwideNetworkPolicy')}) if isinstance(a, list) else None
        add('policy.' + direction + '_allowed_kinds', '|'.join(kinds) if kinds is not None else None)
    add('l7.type', enum(at(flow, 'l7', 'type'), ('REQUEST', 'RESPONSE', 'SAMPLE')))
    add('l7.latency_ns', number(at(flow, 'l7', 'latency_ns')))
    add('http.method', enum(at(flow, 'l7', 'http', 'method'), ('GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS', 'CONNECT', 'TRACE')))
    add('http.status', number(at(flow, 'l7', 'http', 'code'), 100, 599))
    add('dns.rcode', number(at(flow, 'l7', 'dns', 'rcode'), 0, 65535))
    for name in ('qtypes', 'rrtypes'):
        values = at(flow, 'l7', 'dns', name)
        known = ('A', 'AAAA', 'CNAME', 'MX', 'NS', 'PTR', 'SOA', 'SRV', 'TXT', 'ANY')
        add('dns.' + name, '|'.join(sorted({v if v in known else 'OTHER' for v in values if isinstance(v, str)})) if isinstance(values, list) else None)
    return x


def extract(flow):
    x = _base_extract(flow)
    def add(name, value): x.update({name: value, name + '.__missing': float(value is None)})
    def token(value):
        return value if isinstance(value, str) and 0 < len(value) <= 96 and all(c.isalnum() or c in '_/.-' for c in value) else None
    add('policy.verdict', enum(flow.get('verdict'), ('FORWARDED', 'DROPPED', 'AUDIT', 'TRACED', 'TRANSLATED', 'REDIRECTED', 'ERROR', 'VERDICT_UNKNOWN')))
    for direction in ('ingress', 'egress'):

        x.pop('policy.' + direction + '_allowed_kinds'); x.pop('policy.' + direction + '_allowed_kinds.__missing')
        for decision in ('allowed', 'denied'):
            a = flow.get(direction + '_' + decision + '_by')
            add('policy.' + direction + '_' + decision + '_count', float(len(a)) if isinstance(a, list) else None)
            ns = sorted({enum(v.get('namespace'), ('pbl-security', 'kube-system', 'default')) for v in a if isinstance(v, dict) and isinstance(v.get('namespace'), str)}) if isinstance(a, list) else None
            add('policy.' + direction + '_' + decision + '_namespaces', '|'.join(ns) if ns is not None else None)
    for name, source in (('event.flow_type', 'Type'), ('event.trace_reason', 'trace_reason'),
                         ('event.debug_capture_point', 'debug_capture_point'), ('event.socket_translation_point', 'sock_xlate_point'),
                         ('policy.auth_type', 'auth_type')):
        add(name, token(flow.get(source)))
    add('event.proxy_port', number(flow.get('proxy_port'), 0, 65535))
    add('event.interface_present', boolean(isinstance(flow.get('interface'), dict)))
    add('ip.source_translated_scope', ip_scope(at(flow, 'IP', 'source_xlated')))
    for side in ('source', 'destination'):
        workloads = at(flow, side, 'workloads')
        add('endpoint.' + side + '_workload_count', float(len(workloads)) if isinstance(workloads, list) else None)
        kinds = sorted({token(w.get('kind')) for w in workloads if isinstance(w, dict) and token(w.get('kind')) is not None}) if isinstance(workloads, list) else None
        add('endpoint.' + side + '_workload_kinds', '|'.join(kinds) if kinds is not None else None)
        service = flow.get(side + '_service')
        add('service.' + side + '_role', enum(service.get('name'), ROLES + ('kubernetes', 'kube-dns')) if isinstance(service, dict) else None)
        add('service.' + side + '_namespace', enum(service.get('namespace'), ('pbl-security', 'kube-system', 'default')) if isinstance(service, dict) else None)
        mac = at(flow, 'ethernet', side)
        try:
            parts = mac.split(':'); valid = len(parts) == 6 and all(len(p) == 2 and all(c in '0123456789abcdefABCDEF' for c in p) for p in parts)
            first = int(parts[0], 16) if valid else None
        except (AttributeError, ValueError): first = None
        add('ethernet.' + side + '_multicast', boolean(bool(first & 1)) if first is not None else None)
        add('ethernet.' + side + '_local_admin', boolean(bool(first & 2)) if first is not None else None)
    dns = at(flow, 'l7', 'dns')
    add('dns.ttl', number(dns.get('ttl')) if isinstance(dns, dict) else None)
    add('dns.observation_source', token(dns.get('observation_source')) if isinstance(dns, dict) else None)
    for key, name in (('ips', 'answer_ip_count'), ('cnames', 'cname_count')):
        value = dns.get(key) if isinstance(dns, dict) else None
        add('dns.' + name, float(len(value)) if isinstance(value, list) else None)
    query = dns.get('query') if isinstance(dns, dict) else None
    add('dns.query_length', float(len(query)) if isinstance(query, str) else None)
    add('dns.query_labels', float(len(query.rstrip('.').split('.'))) if isinstance(query, str) and query.rstrip('.') else None)
    http = at(flow, 'l7', 'http'); url = http.get('url') if isinstance(http, dict) else None
    add('http.protocol', token(http.get('protocol')) if isinstance(http, dict) else None)
    add('http.url_length', float(len(url)) if isinstance(url, str) else None)
    try: parsed = urlsplit(url) if isinstance(url, str) else None
    except ValueError: parsed = None
    add('http.path_depth', float(len([v for v in parsed.path.split('/') if v])) if parsed is not None else None)
    add('http.query_length', float(len(parsed.query)) if parsed is not None else None)
    headers = http.get('headers') if isinstance(http, dict) else None
    add('http.header_count', float(len(headers)) if isinstance(headers, list) else None)
    kafka = at(flow, 'l7', 'kafka')
    for name in ('error_code', 'api_version'):
        add('kafka.' + name, number(kafka.get(name), -(2**31), 2**31-1) if isinstance(kafka, dict) else None)
    add('kafka.api_key', token(kafka.get('api_key')) if isinstance(kafka, dict) else None)
    topic = kafka.get('topic') if isinstance(kafka, dict) else None
    add('kafka.topic_length', float(len(topic)) if isinstance(topic, str) else None)
    return x


def groups(feature_map):
    result = {}
    for key in feature_map:
        group = key.removesuffix('.__missing')
        result.setdefault(group, []).append(key)
    return {g: tuple(sorted(v)) for g, v in sorted(result.items())}


def schema_sha256():

    return digest({'version': SCHEMA_VERSION, 'fields': approved_fields(), 'groups': groups(extract({})), 'column_encoding': 'json-array-v1'})


def approved_fields():
    return {key: 'numeric' if key in NUMERIC_FIELDS or key.endswith('.__missing') else 'categorical' for key in sorted(extract({}))}
